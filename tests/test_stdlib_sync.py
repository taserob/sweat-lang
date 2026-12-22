#!/usr/bin/env python3
"""Comprehensive test suite for stdlib-sync features:
  1. Cross-OS-thread futex SyncMutex[T] & SyncChannel[T] in std.thread
  2. List[T] higher-order operations (map, filter, fold, sort, sort_by, any, all, find)
     with function references, closures, capturing closures, and RC types (0 leaks)
  3. Zero-libc stdlib modules: std.math, std.io, std.path, std.fs (read_dir/walk_dir),
     std.base64, std.uuid
"""
import base64
import math
import os
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0


def ok(name):
    global PASS
    PASS += 1
    print(f"  [PASS] {name}")


def fail(name, detail=""):
    global FAIL
    FAIL += 1
    print(f"  [FAIL] {name}: {detail}")


def check(cond, name, detail=""):
    if cond:
        ok(name)
    else:
        fail(name, detail)


def run_cmd(cmd, stdin_data=None, env=None, cwd=None, timeout=30):
    return subprocess.run(
        cmd,
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=cwd,
        timeout=timeout,
    )


def build_and_run(td, name, src, stdin_data=None, args=None, expect_rc=0, check_zero_libc=False):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w") as f:
        f.write(src)
    b = run_cmd([SWEAT, "build", fpath, "-o", bpath, "--human"])
    if b.returncode != 0:
        return None, f"build failed ({b.returncode}): {b.stderr}{b.stdout}"
    if check_zero_libc:
        rl = run_cmd(["readelf", "-l", bpath])
        if "INTERP" in rl.stdout:
            return None, f"binary unexpectedly contains PT_INTERP:\n{rl.stdout}"
    r = run_cmd([bpath] + (args or []), stdin_data=stdin_data)
    if expect_rc is not None and r.returncode != expect_rc:
        return r, f"exit {r.returncode} != {expect_rc}: stdout={r.stdout!r} stderr={r.stderr!r}"
    return r, None


def main():
    global SWEAT
    if len(sys.argv) >= 3 and sys.argv[1] == "--compiler":
        SWEAT = os.path.abspath(sys.argv[2])
    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}")
        return 1

    print(f"Running test_stdlib_sync.py using {SWEAT}")

    with tempfile.TemporaryDirectory(prefix="sweat_stdlib_sync_") as td:
        # =====================================================================
        # 1. Cross-OS-thread SyncMutex[T] & SyncChannel[T]
        # =====================================================================
        print("\n=== 1. Cross-OS-thread SyncMutex[T] & SyncChannel[T] ===")

        rr, err = build_and_run(td, "sync_mutex_stress", """module sync_mutex_stress
use std.thread (Thread, SyncMutex)
use std.rt (heap_live_count)

struct SharedState {
  count: Int
  last: String
  tags: List[String]
}

fn run_test() io {
  /* 1a. 8 OS threads racing on SyncMutex[Int] counter (8 * 10000 = 80000) */
  let mtx = SyncMutex.new(0)
  assert mtx.try_lock()
  assert !mtx.try_lock()
  mtx.set(100)
  assert mtx.get() == 100
  mtx.set(0)
  mtx.unlock()

  var threads = List[Thread]()
  for tid in 0..8 {
    let t = Thread.start(fn() -> Int {
      var i = 0
      while i < 10000 {
        mtx.lock()
        let v = mtx.get()
        mtx.set(v + 1)
        mtx.unlock()
        i += 1
      }
      tid + 1
    })
    threads.push(t)
  }
  var tsum = 0
  for i in 0usize..threads.len() {
    tsum += threads[i].join()
  }
  assert tsum == 36
  assert mtx.get() == 80000

  /* 1b. 6 OS threads racing on SyncMutex[SharedState] with RC String & List fields */
  let init_tags = List[String]()
  let smtx = SyncMutex.new(SharedState(count: 0, last: "init-" + "0", tags: init_tags))
  var sthreads = List[Thread]()
  for tid in 0..6 {
    let prefix = "worker-" + String.from_int(tid)
    let t = Thread.start(fn() -> Int {
      var i = 0
      while i < 500 {
        smtx.lock()
        var st = smtx.get()
        st.count += 1
        st.last = prefix + ":" + String.from_int(i)
        if i % 100 == 0 {
          (inout st.tags).push(st.last)
        }
        smtx.set(st)
        smtx.unlock()
        i += 1
      }
      1
    })
    sthreads.push(t)
  }
  for i in 0usize..sthreads.len() {
    let _ = sthreads[i].join()
  }
  let fin = smtx.get()
  assert fin.count == 3000
  assert fin.tags.len() == 30usize
  assert fin.last.starts_with("worker-")
  print("sync-mutex-ok:{mtx.get()}:{fin.count}:{fin.tags.len()}")
}

fn main() io {
  run_test()
  assert heap_live_count() == 0
}
""", check_zero_libc=True)
        check(
            err is None and rr.stdout.strip() == "sync-mutex-ok:80000:3000:30",
            "SyncMutex[Int] & SyncMutex[Struct+RC] 8-thread stress test (0 leaks, zero-libc)",
            err or repr(rr.stdout),
        )

        rr, err = build_and_run(td, "sync_chan_stress", """module sync_chan_stress
use std.thread (Thread, SyncChannel, AtomicInt)
use std.rt (heap_live_count, to_int, str_len)

fn run_test() io {
  /* 1c. Bounded MPMC SyncChannel[Int] (cap=4): 4 producers x 2000 = 8000 items, 4 consumers */
  let ch: SyncChannel[Int] = SyncChannel.new(4usize)
  assert ch.len() == 0usize
  assert !ch.is_closed()
  assert ch.try_recv().is_none()

  let total_sum = AtomicInt.new(0)
  let total_cnt = AtomicInt.new(0)

  var consumers = List[Thread]()
  for c in 0..4 {
    let ct = Thread.start(fn() -> Int {
      var local_sum = 0
      var local_cnt = 0
      loop {
        match ch.recv() {
          .some(v) {
            local_sum += v
            local_cnt += 1
          }
          .none {
            break
          }
        }
      }
      let _ = total_sum.fetch_add(local_sum)
      let _ = total_cnt.fetch_add(local_cnt)
      local_cnt
    })
    consumers.push(ct)
  }

  var producers = List[Thread]()
  for p in 0..4 {
    let base = p * 2000 + 1
    let pt = Thread.start(fn() -> Int {
      var i = 0
      while i < 2000 {
        let sent = ch.send(base + i)
        assert sent
        i += 1
      }
      1
    })
    producers.push(pt)
  }

  for i in 0usize..producers.len() {
    let _ = producers[i].join()
  }
  ch.close()
  assert ch.is_closed()
  assert !ch.send(999999)

  var c_tot = 0
  for i in 0usize..consumers.len() {
    c_tot += consumers[i].join()
  }
  /* Sum of 1..8000 = 8000 * 8001 / 2 = 32004000 */
  assert c_tot == 8000
  assert total_cnt.load() == 8000
  assert total_sum.load() == 32004000

  /* 1d. Bounded MPMC SyncChannel[String] (cap=3) with RC strings + unread drop + failed send drop */
  let sch = SyncChannel[String](3usize)
  let str_cnt = AtomicInt.new(0)
  var scons = List[Thread]()
  for c in 0..3 {
    let ct = Thread.start(fn() -> Int {
      var n = 0
      loop {
        match sch.recv() {
          .some(s) {
            assert s.starts_with("msg-")
            n += 1
          }
          .none {
            break
          }
        }
      }
      let _ = str_cnt.fetch_add(n)
      n
    })
    scons.push(ct)
  }
  var sprods = List[Thread]()
  for p in 0..3 {
    let tag = "msg-" + String.from_int(p) + "-"
    let pt = Thread.start(fn() -> Int {
      var i = 0
      while i < 400 {
        let ok = sch.send(tag + String.from_int(i))
        assert ok
        i += 1
      }
      1
    })
    sprods.push(pt)
  }
  for i in 0usize..sprods.len() {
    let _ = sprods[i].join()
  }
  sch.close()
  for i in 0usize..scons.len() {
    let _ = scons[i].join()
  }
  assert str_cnt.load() == 1200
  /* Failed send on closed channel drops its heap string cleanly */
  assert !sch.send("dropped-" + "on-closed")

  /* 1e. try_recv + unread RC strings dropped cleanly on channel drop + close unblocks full sender */
  let q = SyncChannel[String](2usize)
  assert q.send("one-" + "a")
  assert q.send("two-" + "b")
  assert q.len() == 2usize
  /* Blocked sender woken when close() is called while channel is full */
  let blocked_sender = Thread.start(fn() -> Int {
    let ok = q.send("blocked-" + "sender-val")
    if ok { 1 } else { 0 }
  })
  /* Give sender a tiny bit of work then close; also test try_recv drain */
  let first_opt = q.try_recv()
  match first_opt {
    .some(v) { assert v == "one-a" }
    .none { assert false }
  }
  /* Close channel and let sender finish (either sent after try_recv freed a slot, or returned false) */
  q.close()
  let _ = blocked_sender.join()
  /* Leave remaining unread String(s) in q to test deterministic RC drop */

  /* 1f. Cap=1 maximum-contention rendezvous MPMC (4 producers x 500, 4 consumers) + close broadcast waking 4 blocked senders & 4 blocked receivers */
  let ch1 = SyncChannel[Int](1usize)
  let rsum = AtomicInt.new(0)
  var rcons = List[Thread]()
  for _c in 0..4 {
    rcons.push(Thread.start(fn() -> Int {
      var s = 0
      loop {
        match ch1.recv() {
          .some(v) { s += v }
          .none { break }
        }
      }
      let _ = rsum.fetch_add(s)
      s
    }))
  }
  var rprods = List[Thread]()
  for p in 0..4 {
    let b = p * 500 + 1
    rprods.push(Thread.start(fn() -> Int {
      var i = 0
      while i < 500 {
        assert ch1.send(b + i)
        i += 1
      }
      1
    }))
  }
  for i in 0usize..rprods.len() {
    let _ = rprods[i].join()
  }
  ch1.close()
  for i in 0usize..rcons.len() {
    let _ = rcons[i].join()
  }
  /* 1..2000 = 2000 * 2001 / 2 = 2001000 */
  assert rsum.load() == 2001000

  /* 4 senders blocked on full cap=1 channel ALL wake up cleanly on close() */
  let full_ch = SyncChannel[String](1usize)
  assert full_ch.send("fill-" + "slot")
  let woke_senders = AtomicInt.new(0)
  var bs_list = List[Thread]()
  for bi in 0..4 {
    let tag = "blk-" + String.from_int(bi)
    bs_list.push(Thread.start(fn() -> Int {
      let ok = full_ch.send(tag)
      assert !ok
      let _ = woke_senders.fetch_add(1)
      1
    }))
  }
  full_ch.close()
  for i in 0usize..bs_list.len() {
    let _ = bs_list[i].join()
  }
  assert woke_senders.load() == 4

  print("sync-chan-ok:{total_sum.load()}:{str_cnt.load()}")
}

fn main() io {
  run_test()
  assert heap_live_count() == 0
}
""", check_zero_libc=True)
        check(
            err is None and rr.stdout.strip() == "sync-chan-ok:32004000:1200",
            "SyncChannel[Int] & SyncChannel[String] MPMC futex stress + close/try_recv/drop (0 leaks, zero-libc)",
            err or repr(rr.stdout),
        )

        # =====================================================================
        # 2. List[T] Higher-Order Operations
        # =====================================================================
        print("\n=== 2. List[T] Higher-Order Operations (map, filter, fold, sort, sort_by, any, all, find) ===")

        rr, err = build_and_run(td, "list_hofs", """module list_hofs
use std.rt (heap_live_count, to_int, str_len)

struct Item {
  key: Int
  label: String
}

struct BigRec {
  id: Int
  score: Int
  name: String
  note: String
}

fn ref_str_len(ref s: String) -> Int {
  to_int(str_len(s))
}

fn double_i(x: Int) -> Int {
  x * 2
}

fn is_even(x: Int) -> Bool {
  x % 2 == 0
}

fn add_i(acc: Int, x: Int) -> Int {
  acc + x
}

fn cmp_desc(a: Int, b: Int) -> Int {
  b - a
}

fn is_gt_four(x: Int) -> Bool {
  x > 4
}

fn is_pos(x: Int) -> Bool {
  x > 0
}

fn shout(s: String) -> String {
  s + "!"
}

fn is_long(s: String) -> Bool {
  s.len() >= 4usize
}

fn join_dash(acc: String, s: String) -> String {
  if acc.is_empty() {
    s
  } else {
    acc + "-" + s
  }
}

fn cmp_str_len_desc(a: String, b: String) -> Bool {
  a.len() > b.len()
}

fn run_hofs() io {
  /* 2a. Int list with function references */
  var xs = List[Int]()
  xs.push(5)
  xs.push(2)
  xs.push(4)
  xs.push(1)
  xs.push(3)

  let mapped_ref = xs.map(double_i)
  assert mapped_ref.len() == 5usize
  assert mapped_ref[0] == 10 && mapped_ref[4] == 6

  let evens_ref = xs.filter(is_even)
  assert evens_ref.len() == 2usize && evens_ref[0] == 2 && evens_ref[1] == 4

  let sum_ref = xs.fold(0, add_i)
  assert sum_ref == 15

  let sorted_asc = xs.sort()
  assert sorted_asc[0] == 1 && sorted_asc[1] == 2 && sorted_asc[2] == 3 && sorted_asc[3] == 4 && sorted_asc[4] == 5
  /* Original xs untouched */
  assert xs[0] == 5

  let sorted_desc = xs.sort_by(cmp_desc)
  assert sorted_desc[0] == 5 && sorted_desc[1] == 4 && sorted_desc[4] == 1

  assert xs.any(is_gt_four)
  assert !evens_ref.any(is_gt_four)
  assert xs.all(is_pos)
  assert !xs.all(is_even)

  match xs.find(is_even) {
    .some(v) { assert v == 2 }
    .none { assert false }
  }
  assert xs.find(fn(x) x > 100).is_none()

  /* 2b. Capturing closures, short closures, early return in closure, chained pipeline */
  let mult = 10
  let bias = 3
  let pipe = xs.filter(fn(x) x >= 2).map(fn(x) {
    if x == 2 {
      return 999
    }
    x * mult + bias
  }).sort()
  /* Elements >= 2: 5,2,4,3 -> 53, 999, 43, 33 -> sorted: 33, 43, 53, 999 */
  assert pipe.len() == 4usize
  assert pipe[0] == 33 && pipe[1] == 43 && pipe[2] == 53 && pipe[3] == 999

  /* 2c. Empty list edge cases */
  let empty = List[Int]()
  assert empty.map(double_i).is_empty()
  assert empty.filter(is_even).is_empty()
  assert empty.fold(42, add_i) == 42
  assert empty.sort().is_empty()
  assert empty.sort_by(cmp_desc).is_empty()
  assert !empty.any(is_pos)
  assert empty.all(is_pos)
  assert empty.find(is_pos).is_none()

  /* 2d. F64 sort */
  var fs = List[F64]()
  fs.push(3.5)
  fs.push(-1.25)
  fs.push(0.0)
  fs.push(2.0)
  let sfs = fs.sort()
  assert sfs[0] == -1.25 && sfs[1] == 0.0 && sfs[2] == 2.0 && sfs[3] == 3.5

  /* 2e. RC String HOFs: fn refs + capturing String closures + sort + sort_by (Bool) + fold(String) */
  var ss = List[String]()
  ss.push("cherry" + "")
  ss.push("fig" + "")
  ss.push("apple" + "")
  ss.push("banana" + "")
  ss.push("date" + "")

  let prefix = "p:" + "tag:"
  let tagged = ss.map(fn(s) prefix + s)
  assert tagged[0] == "p:tag:cherry" && tagged[2] == "p:tag:apple"

  let shouted = ss.map(shout)
  assert shouted[1] == "fig!"

  let long_s = ss.filter(is_long)
  assert long_s.len() == 4usize

  let sorted_s = ss.sort()
  assert sorted_s[0] == "apple" && sorted_s[1] == "banana" && sorted_s[2] == "cherry" && sorted_s[3] == "date" && sorted_s[4] == "fig"

  let by_len = ss.sort_by(cmp_str_len_desc)
  assert by_len[0] == "cherry" && by_len[1] == "banana" && by_len[4] == "fig"

  let joined = sorted_s.fold("", join_dash)
  assert joined == "apple-banana-cherry-date-fig"

  let target_pre = "ban" + ""
  assert ss.any(fn(s) s.starts_with(target_pre))
  assert ss.all(fn(s) s.len() >= 3usize)
  match ss.find(fn(s) s.starts_with(target_pre)) {
    .some(found) { assert found == "banana" }
    .none { assert false }
  }

  /* 2f. RC Structs + stability verification in sort_by + capturing comparator */
  var items = List[Item]()
  items.push(Item(key: 2, label: "first-" + "2"))
  items.push(Item(key: 1, label: "only-" + "1"))
  items.push(Item(key: 2, label: "second-" + "2"))
  items.push(Item(key: 3, label: "only-" + "3"))
  items.push(Item(key: 2, label: "third-" + "2"))

  let dir = 1
  let stable_sorted = items.sort_by(fn(a, b) (a.key - b.key) * dir)
  assert stable_sorted[0].label == "only-1"
  assert stable_sorted[1].label == "first-2"
  assert stable_sorted[2].label == "second-2"
  assert stable_sorted[3].label == "third-2"
  assert stable_sorted[4].label == "only-3"

  let labels = stable_sorted.map(fn(it) it.label)
  let total_key = stable_sorted.fold(0, fn(acc, it) acc + it.key)
  assert labels.len() == 5usize && total_key == 10

  /* 2g. Large 200-element deterministic pseudo-random sort */
  var big = List[Int]()
  var seed = 1234567
  var k = 0
  while k < 200 {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff
    big.push(seed % 97 - 48)
    k += 1
  }
  let sbig = big.sort()
  assert sbig.len() == 200usize
  var bi = 1usize
  while bi < sbig.len() {
    assert sbig[bi - 1usize] <= sbig[bi]
    bi += 1usize
  }
  let sum_before = big.fold(0, add_i)
  let sum_after = sbig.fold(0, add_i)
  assert sum_before == sum_after

  /* 2h. >16B RC BigRec (48B, stack-passed & sret-returned!) through map, filter, fold, sort_by, any, all, find + ref-param fn-ref */
  var recs = List[BigRec]()
  recs.push(BigRec(id: 3, score: 30, name: "n" + "3", note: "desc-" + "three"))
  recs.push(BigRec(id: 1, score: 10, name: "n" + "1", note: "desc-" + "one"))
  recs.push(BigRec(id: 2, score: 20, name: "n" + "2", note: "desc-" + "two"))
  let boosted = recs.map(fn(r) BigRec(id: r.id, score: r.score + 5, name: r.name + "!", note: r.note))
  let s_recs = boosted.sort_by(fn(a, b) a.id - b.id)
  assert s_recs[0].id == 1 && s_recs[0].score == 15 && s_recs[0].name == "n1!"
  assert s_recs[2].id == 3 && s_recs[2].score == 35 && s_recs[2].note == "desc-three"
  let big_fold = s_recs.fold(BigRec(id: 0, score: 0, name: "", note: ""), fn(acc, r) BigRec(
    id: acc.id + r.id,
    score: acc.score + r.score,
    name: acc.name + r.name,
    note: r.note
  ))
  assert big_fold.id == 6 && big_fold.score == 75 && big_fold.name == "n1!n2!n3!"
  let filtered_big = s_recs.filter(fn(r) r.score >= 25)
  assert filtered_big.len() == 2usize
  assert s_recs.any(fn(r) r.name == "n2!")
  assert s_recs.all(fn(r) r.score >= 15)
  match s_recs.find(fn(r) r.id == 2) {
    .some(r) { assert r.note == "desc-two" }
    .none { assert false }
  }
  /* First-class fn var & ref-param fn-ref */
  let fvar: fn(Int) -> Int = double_i
  assert xs.map(fvar)[0] == 10
  let slens = ss.map(ref_str_len)
  assert slens[0] == 6 && slens[1] == 3

  /* Fallible callback on List.map -> List[Result[Int, String]] with 0 leaks */
  let res_list = xs.map(fn(x: Int) fails String -> Int {
    if x == 4 {
      fail "bad-" + "four"
    }
    x * 3
  })
  assert res_list.len() == 5usize
  assert res_list[0].is_ok() && res_list[2].is_err()

  print("list-hofs-ok:{sum_ref}:{joined}:{total_key}")
}

fn main() io {
  run_hofs()
  assert heap_live_count() == 0
}
""", check_zero_libc=True)
        check(
            err is None and rr.stdout.strip() == "list-hofs-ok:15:apple-banana-cherry-date-fig:10",
            "List[T] all 8 HOFs (Int, F64, String, Struct, fn-refs, capturing closures, stability, 0 leaks)",
            err or repr(rr.stdout),
        )

        # 2-neg. Negative compile-fail regression tests for fails callbacks on HOFs & ref/inout closures/fn-refs
        neg_cases = [
            ("hof_filter_fails", """module n1
fn f(x: Int) fails String -> Bool {
  if x < 0 { fail "e" }
  true
}
fn main() {
  var xs = List[Int]()
  xs.push(1)
  let _ = xs.filter(f)
}
"""),
            ("hof_fold_fails", """module n2
fn f(a: Int, x: Int) fails String -> Int {
  if x < 0 { fail "e" }
  a + x
}
fn main() {
  var xs = List[Int]()
  xs.push(1)
  let _ = xs.fold(0, f)
}
"""),
            ("hof_sortby_fails", """module n3
fn f(a: Int, b: Int) fails String -> Int {
  if a < 0 { fail "e" }
  a - b
}
fn main() {
  var xs = List[Int]()
  xs.push(1)
  let _ = xs.sort_by(f)
}
"""),
            ("hof_any_fails", """module n4
fn f(x: Int) fails String -> Bool {
  if x < 0 { fail "e" }
  true
}
fn main() {
  var xs = List[Int]()
  xs.push(1)
  let _ = xs.any(f)
}
"""),
            ("hof_all_fails", """module n5
fn f(x: Int) fails String -> Bool {
  if x < 0 { fail "e" }
  true
}
fn main() {
  var xs = List[Int]()
  xs.push(1)
  let _ = xs.all(f)
}
"""),
            ("hof_find_fails", """module n6
fn f(x: Int) fails String -> Bool {
  if x < 0 { fail "e" }
  true
}
fn main() {
  var xs = List[Int]()
  xs.push(1)
  let _ = xs.find(f)
}
"""),
            ("clos_ref_param", """module n7
fn main() {
  var xs = List[Int]()
  xs.push(1)
  let _ = xs.map(fn(ref x: Int) -> Int { x + 1 })
}
"""),
            ("clos_inout_param", """module n8
fn main() {
  var xs = List[Int]()
  xs.push(1)
  let _ = xs.map(fn(inout x: Int) -> Int {
    x += 1
    x
  })
}
"""),
            ("fnref_inout_param", """module n9
fn bump(inout x: Int) -> Int {
  x += 1
  x
}
fn main() {
  var xs = List[Int]()
  xs.push(1)
  let _ = xs.map(bump)
}
"""),
        ]
        neg_bad = []
        for nname, nsrc in neg_cases:
            nf = os.path.join(td, f"{nname}.swt")
            nb = os.path.join(td, f"{nname}.bin")
            with open(nf, "w") as f:
                f.write(nsrc)
            br = run_cmd([SWEAT, "build", nf, "-o", nb, "--human"])
            if br.returncode == 0 or "E0601" not in (br.stderr + br.stdout):
                neg_bad.append(f"{nname}: rc={br.returncode} out={br.stderr!r}")
        check(
            not neg_bad,
            f"List HOF & closure negative diagnostics ({len(neg_cases)} cases reject fails-callbacks & ref/inout params with E0601)",
            "; ".join(neg_bad[:4]),
        )

        # =====================================================================
        # 3. std.math — IEEE-754 accuracy vs Python math (zero -lm)
        # =====================================================================
        print("\n=== 3. std.math (pure IEEE-754, zero -lm, ~1e-12+ vs Python math) ===")

        math_cases = [
            ("pi_fn", "pi()", math.pi),
            ("e_fn", "e()", math.e),
            ("PI_const", "PI", math.pi),
            ("E_const", "E", math.e),
            ("abs_neg", "abs(-42.75)", abs(-42.75)),
            ("abs_pos", "abs(13.5)", abs(13.5)),
            ("min_1", "min(3.5, -2.25)", min(3.5, -2.25)),
            ("max_1", "max(3.5, -2.25)", max(3.5, -2.25)),
            ("floor_pos", "floor(3.7)", math.floor(3.7)),
            ("floor_neg", "floor(-3.2)", math.floor(-3.2)),
            ("floor_int", "floor(-5.0)", math.floor(-5.0)),
            ("floor_small_neg", "floor(-0.25)", math.floor(-0.25)),
            ("floor_huge", "floor(1.5e20)", math.floor(1.5e20)),
            ("ceil_pos", "ceil(3.2)", math.ceil(3.2)),
            ("ceil_neg", "ceil(-3.7)", math.ceil(-3.7)),
            ("ceil_int", "ceil(4.0)", math.ceil(4.0)),
            ("ceil_small_pos", "ceil(0.25)", math.ceil(0.25)),
            ("sqrt_0", "sqrt(0.0)", math.sqrt(0.0)),
            ("sqrt_2", "sqrt(2.0)", math.sqrt(2.0)),
            ("sqrt_9", "sqrt(9.0)", math.sqrt(9.0)),
            ("sqrt_big", "sqrt(1.23456789e100)", math.sqrt(1.23456789e100)),
            ("sqrt_tiny", "sqrt(2.5e-100)", math.sqrt(2.5e-100)),
            ("sqrt_sub", "sqrt(f64_from_bits(0x0000100000000000u64))", math.sqrt(struct.unpack("<d", struct.pack("<Q", 0x0000100000000000))[0])),
            ("exp_0", "exp(0.0)", math.exp(0.0)),
            ("exp_1", "exp(1.0)", math.exp(1.0)),
            ("exp_neg1", "exp(-1.0)", math.exp(-1.0)),
            ("exp_10", "exp(10.5)", math.exp(10.5)),
            ("exp_neg20", "exp(-20.25)", math.exp(-20.25)),
            ("exp_700", "exp(700.0)", math.exp(700.0)),
            ("exp_neg700", "exp(-700.0)", math.exp(-700.0)),
            ("ln_1", "ln(1.0)", math.log(1.0)),
            ("ln_e", "ln(e())", math.log(math.e)),
            ("ln_2", "ln(2.0)", math.log(2.0)),
            ("ln_1p_tiny", "ln(1.0 + 1.0e-9)", math.log(1.0 + 1.0e-9)),
            ("ln_big", "ln(1.23456789e200)", math.log(1.23456789e200)),
            ("ln_tiny", "ln(1.0e-200)", math.log(1.0e-200)),
            ("ln_sub", "ln(f64_from_bits(0x0000100000000000u64))", math.log(struct.unpack("<d", struct.pack("<Q", 0x0000100000000000))[0])),
            ("pow_2_10", "pow(2.0, 10.0)", math.pow(2.0, 10.0)),
            ("pow_neg_odd", "pow(-2.5, 3.0)", math.pow(-2.5, 3.0)),
            ("pow_neg_even", "pow(-2.5, 4.0)", math.pow(-2.5, 4.0)),
            ("pow_frac", "pow(2.5, 3.7)", math.pow(2.5, 3.7)),
            ("pow_neg_exp", "pow(3.2, -4.5)", math.pow(3.2, -4.5)),
            ("pow_zero_exp", "pow(0.0, 0.0)", math.pow(0.0, 0.0)),
            ("pow_sqrt", "pow(7.0, 0.5)", math.pow(7.0, 0.5)),
            ("pow_sub_pos", "pow(2.0, -1050.0)", math.pow(2.0, -1050.0)),
            ("pow_sub_neg_odd", "pow(-2.0, -1051.0)", math.pow(-2.0, -1051.0)),
            ("pow_sub_min", "pow(2.0, -1074.0)", math.pow(2.0, -1074.0)),
            ("pow_sub_half", "pow(0.5, 1050.0)", math.pow(0.5, 1050.0)),
            ("sin_0", "sin(0.0)", math.sin(0.0)),
            ("sin_pi6", "sin(pi() / 6.0)", math.sin(math.pi / 6.0)),
            ("sin_pi2", "sin(pi() / 2.0)", math.sin(math.pi / 2.0)),
            ("sin_pi", "sin(pi())", math.sin(math.pi)),
            ("sin_neg", "sin(-2.3)", math.sin(-2.3)),
            ("sin_big", "sin(1000000.0)", math.sin(1000000.0)),
            ("cos_0", "cos(0.0)", math.cos(0.0)),
            ("cos_pi3", "cos(pi() / 3.0)", math.cos(math.pi / 3.0)),
            ("cos_pi", "cos(pi())", math.cos(math.pi)),
            ("cos_neg", "cos(-4.7)", math.cos(-4.7)),
            ("cos_big", "cos(1000000.0)", math.cos(1000000.0)),
            ("tan_0", "tan(0.0)", math.tan(0.0)),
            ("tan_pi4", "tan(pi() / 4.0)", math.tan(math.pi / 4.0)),
            ("tan_neg", "tan(-1.1)", math.tan(-1.1)),
            ("tan_big", "tan(12345.67)", math.tan(12345.67)),
        ]
        for value in (262144.0, -1e20, 1e100, -1e300, sys.float_info.max):
            bits = struct.unpack("<Q", struct.pack("<d", value))[0]
            for fn in ("sin", "cos", "tan"):
                math_cases.append((f"{fn}_{value}", f"{fn}(f64_from_bits(0x{bits:016x}u64))", getattr(math, fn)(value)))
        for value in (-1e300, -2.0, -1.0, -0.75, -0.1, 0.0, 0.5, 1.0, 2.0, 1e300):
            for fn in ("atan", "cbrt", "asin", "acos"):
                if fn in ("asin", "acos") and abs(value) > 1.0:
                    continue
                math_cases.append((f"{fn}_{value}", f"{fn}({value:.17e})", getattr(math, fn)(value)))
        for y, x in ((3.0, 4.0), (-3.0, 4.0), (3.0, -4.0), (-3.0, -4.0), (1e-300, 1e-300), (1e300, 1e300)):
            for fn in ("atan2", "hypot"):
                math_cases.append((f"{fn}_{y}_{x}", f"{fn}({y:.17e}, {x:.17e})", getattr(math, fn)(y, x)))
        emit_lines = []
        for label, expr, _ in math_cases:
            emit_lines.append(f'  print("{label}:" + String.from_u64(f64_bits({expr})))')
        math_src = """module math_test
use std.math (PI, E, pi, e, sqrt, sin, cos, tan, exp, ln, pow, abs, floor, ceil, round, min, max, is_nan, is_inf, atan, atan2, asin, acos, hypot, cbrt)
use std.rt (f64_bits, f64_from_bits, heap_live_count)

fn run_math() io {
  let neg_zero = f64_from_bits(0x8000000000000000u64)
  let neg_inf = f64_from_bits(0xfff0000000000000u64)
  assert round(f64_from_bits(0x3fdfffffffffffffu64)) == 0.0
  assert round(4503599627370497.0) == 4503599627370497.0
  assert f64_bits(round(neg_zero)) == f64_bits(neg_zero)
  assert round(-0.5) == -1.0 && round(0.5) == 1.0
  assert f64_bits(pow(neg_zero, 3.0)) == f64_bits(neg_zero)
  assert f64_bits(pow(neg_inf, -3.0)) == f64_bits(neg_zero)
  assert pow(neg_zero, -3.0) == neg_inf
  assert pow(neg_inf, 3.0) == neg_inf
  assert f64_bits(atan2(neg_zero, 1.0)) == f64_bits(neg_zero)
  assert atan2(neg_zero, neg_zero) == -pi()
  assert is_nan(asin(2.0)) && is_nan(acos(-2.0))
  assert is_inf(hypot(neg_inf, sqrt(-1.0)))
  assert f64_bits(cbrt(neg_zero)) == f64_bits(neg_zero)
  assert f64_bits(pow(neg_zero, 0.5)) == 0u64
  assert is_nan(sqrt(-1.0))
  assert is_nan(ln(-5.0))
  assert is_inf(ln(0.0)) && ln(0.0) < 0.0
  assert is_inf(exp(800.0)) && exp(800.0) > 0.0
  assert exp(-800.0) == 0.0
  assert is_nan(pow(-2.0, 0.5))
""" + "\n".join(emit_lines) + """
}

fn main() io {
  run_math()
  assert heap_live_count() == 0
}
"""
        rr, err = build_and_run(td, "math_test", math_src, check_zero_libc=True)
        if err is not None:
            fail("std.math build/run", err)
        else:
            got_map = {}
            for line in rr.stdout.strip().splitlines():
                k, v = line.split(":", 1)
                got_map[k] = struct.unpack("<d", struct.pack("<Q", int(v)))[0]
            worst_err = 0.0
            worst_name = ""
            mismatches = []
            for label, _, expected in math_cases:
                got = got_map[label]
                if expected == 0.0 or abs(expected) < 1e-14 and label in ("sin_pi",):
                    rel = abs(got - expected)
                else:
                    rel = abs(got - expected) / abs(expected)
                if rel > worst_err:
                    worst_err = rel
                    worst_name = label
                if not math.isfinite(got) or rel > 1e-12:
                    mismatches.append(f"{label}: got={got!r} expected={expected!r} rel={rel:.3e}")
            check(
                not mismatches,
                f"std.math {len(math_cases)} cases accurate vs Python math (worst={worst_err:.2e} on {worst_name}, zero-libc, 0 leaks)",
                "; ".join(mismatches[:5]),
            )

        # =====================================================================
        # 4. std.io (read_line, BufReader, BufWriter)
        # =====================================================================
        print("\n=== 4. std.io (read_line, BufReader, BufWriter) ===")

        io_file = os.path.join(td, "buf_test.txt")
        rr, err = build_and_run(
            td,
            "io_test",
            f"""module io_test
use std.io (println, read_line, BufReader, BufWriter)
use std.rt (heap_live_count, to_u64)
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_OPENAT: Int = 56
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_OPENAT: Int = 257

fn run_io() io fails IoError -> Unit {{
  /* 4a. stdin read_line (CRLF, LF, empty line, final line without LF, EOF) */
  var lines = List[String]()
  loop {{
    match read_line()? {{
      .some(line) {{
        lines.push(line)
      }}
      .none {{
        break
      }}
    }}
  }}
  assert lines.len() == 4usize
  assert lines[0] == "hello stdin"
  assert lines[1] == "windows crlf"
  assert lines[2] == ""
  assert lines[3] == "no trailing newline"

  /* 4b. BufWriter with small capacity (12B) + buffered() + flush + large write */
  let path = "{io_file}"
  var bw = BufWriter.create(path)?
  /* Re-test with small capacity via fd using BufWriter.with_capacity on a second file */
  (inout bw).write("alpha")?
  assert bw.buffered() == 5usize
  (inout bw).write_line("-line1")?
  (inout bw).write_line("line2-with-longer-payload-0123456789abcdef")?
  let raw = "raw-bytes\\n".as_bytes()
  (inout bw).write_bytes(raw)?
  (inout bw).write("tail-no-nl")?
  (inout bw).close()?

  /* 4c. BufReader with tiny capacity (7B) forcing multi-refill across lines */
  var br0 = BufReader.open(path)?
  assert br0.as_raw_fd() >= 0i32
  let all_txt = (inout br0).read_all()?
  (inout br0).close()
  assert br0.as_raw_fd() == -1i32
  assert all_txt == "alpha-line1\\nline2-with-longer-payload-0123456789abcdef\\nraw-bytes\\ntail-no-nl"

  /* Read back line-by-line with BufReader.open */
  var br = BufReader.open(path)?
  var rlines = List[String]()
  loop {{
    match (inout br).read_line()? {{
      .some(ln) {{ rlines.push(ln) }}
      .none {{ break }}
    }}
  }}
  (inout br).close()
  assert rlines.len() == 4usize
  assert rlines[0] == "alpha-line1"
  assert rlines[1] == "line2-with-longer-payload-0123456789abcdef"
  assert rlines[2] == "raw-bytes"
  assert rlines[3] == "tail-no-nl"

  /* Read fixed bytes with BufReader.read_bytes */
  var br2 = BufReader.open(path)?
  let head5 = (inout br2).read_bytes(5usize)?
  (inout br2).close()
  assert head5.as_string() == "alpha"

  /* 4d. Small-capacity BufWriter.with_capacity(fd, 8) + BufReader.with_capacity(fd, 7) */
  let small_path = "{io_file}.small"
  let cp_w = unsafe {{ std.core.cstr_alloc(small_path) }}
  let wfd = unsafe {{ std.rt.syscall(SYS_OPENAT, -100, cp_w, 1 | 64 | 512 | 524288, 420) }}
  unsafe {{ std.rt.heap_free(cp_w) }}
  assert wfd >= 0
  var sbw = BufWriter.with_capacity(wfd, 8usize)
  (inout sbw).write("12345")?
  assert sbw.buffered() == 5usize
  (inout sbw).write("67890-exceeds-8B-cap\\nsecond-long-line-across-many-refills")?
  (inout sbw).close()?

  let cp_r = unsafe {{ std.core.cstr_alloc(small_path) }}
  let rfd = unsafe {{ std.rt.syscall(SYS_OPENAT, -100, cp_r, 524288, 0) }}
  unsafe {{ std.rt.heap_free(cp_r) }}
  assert rfd >= 0
  var sbr = BufReader.with_capacity(rfd, 7usize)
  let sl1 = (inout sbr).read_line()?
  let sl2 = (inout sbr).read_line()?
  let sl3 = (inout sbr).read_line()?
  (inout sbr).close()
  assert sl1.unwrap_or("") == "1234567890-exceeds-8B-cap"
  assert sl2.unwrap_or("") == "second-long-line-across-many-refills"
  assert sl3.is_none()

  println("io-ok:" + String.from_u64(to_u64(lines.len())) + ":" + String.from_u64(to_u64(rlines.len())))
}}

fn main() io fails IoError -> Unit {{
  run_io()?
  assert heap_live_count() == 0
}}
""",
            stdin_data="hello stdin\nwindows crlf\r\n\nno trailing newline",
            check_zero_libc=True,
        )
        check(
            err is None and rr.stdout.strip() == "io-ok:4:4",
            "std.io read_line (stdin), BufReader, BufWriter, println (0 leaks, zero-libc)",
            err or repr(rr.stdout),
        )

        # =====================================================================
        # 5. std.path
        # =====================================================================
        print("\n=== 5. std.path (join, dirname, basename, extension, normalize, is_abs, with_ext) ===")

        rr, err = build_and_run(td, "path_test", """module path_test
use std.path (join, dirname, basename, extension, normalize, is_abs, with_ext)
use std.rt (heap_live_count, heap_alloc_count)

fn run_path() io {
  assert is_abs("/usr/bin")
  assert is_abs("/")
  assert !is_abs("foo/bar")
  assert !is_abs("")

  assert join("/a/b", "c.txt") == "/a/b/c.txt"
  assert join("/a/b/", "c.txt") == "/a/b/c.txt"
  assert join("/a/b", "/etc/hosts") == "/etc/hosts"
  assert join("", "rel") == "rel"
  assert join("/a/b", "") == "/a/b"

  assert dirname("/a/b/c.txt") == "/a/b"
  assert dirname("/a/b/") == "/a"
  assert dirname("/a") == "/"
  assert dirname("/") == "/"
  assert dirname("foo.txt") == "."
  assert dirname("") == "."

  assert basename("/a/b/c.txt") == "c.txt"
  assert basename("/a/b/") == "b"
  assert basename("/") == "/"
  assert basename("foo.txt") == "foo.txt"
  assert basename("") == ""

  assert extension("foo.txt").unwrap_or("") == "txt"
  assert extension("/a.b/archive.tar.gz").unwrap_or("") == "gz"
  assert extension("/a.b/Makefile").is_none()
  assert extension(".gitignore").is_none()
  assert extension(".config.json").unwrap_or("") == "json"
  assert extension(".").is_none()
  assert extension("..").is_none()

  assert normalize("/a/b/../c/./d//") == "/a/c/d"
  assert normalize("/../../a/b") == "/a/b"
  assert normalize("a/b/../../..") == ".."
  assert normalize("./a/./b") == "a/b"
  assert normalize("") == "."
  assert normalize("/") == "/"
  assert normalize("a/b/..") == "a"

  assert with_ext("/a/b/foo.txt", "md") == "/a/b/foo.md"
  assert with_ext("/a/b/foo.txt", ".rs") == "/a/b/foo.rs"
  assert with_ext("/a/b/foo.tar.gz", "xz") == "/a/b/foo.tar.xz"
  assert with_ext("/a.b/foo", "txt") == "/a.b/foo.txt"
  assert with_ext("/a/b/foo.txt", "") == "/a/b/foo"
  assert with_ext(".bashrc", "bak") == ".bashrc.bak"
  assert with_ext("//", "txt") == "/"
  assert with_ext("/a.b///etc.///", ".toml") == "/a.b///etc.toml"
  assert with_ext("/a.b///.files///", "") == "/a.b///.files"
  assert dirname("///") == "/" && basename("///") == "/"
  assert dirname("///foo///") == "/" && basename("///foo///") == "foo"
  assert extension("a/b.///").is_none()
  let before = heap_alloc_count()
  assert extension("/dir.ext///.name/").is_none()
  assert basename("README") == "README"
  assert dirname("file.txt") == "."
  assert heap_alloc_count() == before
  assert extension("file.tar.gz///").unwrap_or("") == "gz"
  assert heap_alloc_count() == before + 1u64

  // Exercise every position in a word and the remaining prefix.
  for n in 1usize..25usize {
    let tail = "abcdefghijklmnopqrstuvwx".slice(0usize, n)
    let plain = "parent.ext/" + tail
    assert basename(plain) == tail && extension(plain).is_none()
    assert extension("parent.ext/." + tail).is_none()
    assert extension("name." + tail).unwrap_or("") == tail
  }
  let mark = heap_alloc_count()
  assert with_ext("dir/.file.tar.gz///", "xz") == "dir/.file.tar.xz"
  assert heap_alloc_count() == mark + 1u64
  assert with_ext("dir/archive", ".txt") == "dir/archive.txt"
  assert heap_alloc_count() == mark + 2u64
  assert with_ext("dir/.hidden", ".") == "dir/.hidden"
  assert heap_alloc_count() == mark + 2u64

  print("path-ok")
}

fn main() io {
  run_path()
  assert heap_live_count() == 0
}
""", check_zero_libc=True)
        check(
            err is None and rr.stdout.strip() == "path-ok",
            "std.path all 7 operations & edge cases (0 leaks, zero-libc)",
            err or repr(rr.stdout),
        )

        # =====================================================================
        # 6. std.fs (read_dir & walk_dir via getdents64)
        # =====================================================================
        print("\n=== 6. std.fs (read_dir & walk_dir via Linux getdents64) ===")

        walk_root = os.path.join(td, "walk_tree")
        os.makedirs(os.path.join(walk_root, "sub1", "deep"))
        os.makedirs(os.path.join(walk_root, "sub2"))
        with open(os.path.join(walk_root, "a.txt"), "w") as f:
            f.write("A")
        with open(os.path.join(walk_root, "sub1", "b.txt"), "w") as f:
            f.write("B")
        with open(os.path.join(walk_root, "sub1", "deep", "c.txt"), "w") as f:
            f.write("C")
        with open(os.path.join(walk_root, "sub2", "d.txt"), "w") as f:
            f.write("D")
        # Symlink back to parent to verify walk_dir does NOT loop infinitely!
        os.symlink(walk_root, os.path.join(walk_root, "sub1", "cycle_link"))
        # Many-file dir (>200 entries) to force multiple getdents64(217) buffer refills
        many_dir = os.path.join(td, "many_files")
        os.makedirs(many_dir)
        for fi in range(220):
            with open(os.path.join(many_dir, f"entry_{fi:03d}_longfilename_padding.txt"), "w") as f:
                f.write("x")
        empty_dir = os.path.join(td, "empty_dir")
        os.makedirs(empty_dir)

        rr, err = build_and_run(
            td,
            "fs_walk_test",
            f"""module fs_walk_test
use std.fs (read_dir, walk_dir, read_to_string, is_dir, is_file, exists)
use std.rt (heap_live_count, to_u64)

fn run_fs() io fails IoError -> Unit {{
  let root = "{walk_root}"
  assert exists(root) && is_dir(root)
  let top = read_dir(root)?.sort()
  assert top.len() == 3usize
  assert top[0] == "a.txt" && top[1] == "sub1" && top[2] == "sub2"

  let walked = walk_dir(root)?.sort()
  /* Expect: a.txt, sub1, sub1/b.txt, sub1/cycle_link, sub1/deep, sub1/deep/c.txt, sub2, sub2/d.txt = 8 entries */
  assert walked.len() == 8usize
  assert walked[0] == root + "/a.txt"
  assert walked[1] == root + "/sub1"
  assert walked[2] == root + "/sub1/b.txt"
  assert walked[3] == root + "/sub1/cycle_link"
  assert walked[4] == root + "/sub1/deep"
  assert walked[5] == root + "/sub1/deep/c.txt"
  assert walked[6] == root + "/sub2"
  assert walked[7] == root + "/sub2/d.txt"

  assert is_file(walked[5])
  assert read_to_string(walked[5])? == "C"

  /* Error on non-existent directory */
  let bad = walk_dir(root + "/does_not_exist")
  assert bad.is_err()

  /* Multi-refill getdents64 (>200 entries) + empty dir */
  let many = read_dir("{many_dir}")?
  assert many.len() == 220usize
  let many_w = walk_dir("{many_dir}")?
  assert many_w.len() == 220usize
  let emp = read_dir("{empty_dir}")?
  assert emp.is_empty()
  let emp_w = walk_dir("{empty_dir}")?
  assert emp_w.is_empty()

  print("fs-walk-ok:" + String.from_u64(to_u64(top.len())) + ":" + String.from_u64(to_u64(walked.len())))
}}

fn main() io fails IoError -> Unit {{
  run_fs()?
  assert heap_live_count() == 0
}}
""",
            check_zero_libc=True,
        )
        check(
            err is None and rr.stdout.strip() == "fs-walk-ok:3:8",
            "std.fs read_dir + walk_dir (getdents64, symlink-cycle safe, error handling, 0 leaks)",
            err or repr(rr.stdout),
        )

        # =====================================================================
        # 7. std.base64 (RFC 4648 standard + URL-safe)
        # =====================================================================
        print("\n=== 7. std.base64 (standard + URL-safe encode/decode + strict error checks) ===")

        bin_payload = bytes(range(256))
        exp_std = base64.b64encode(bin_payload).decode("ascii")
        exp_url = base64.urlsafe_b64encode(bin_payload).decode("ascii")
        exp_url_nopad = exp_url.rstrip("=")

        rr, err = build_and_run(
            td,
            "base64_test",
            f"""module base64_test
use std.base64 (encode, encode_str, decode, decode_str, encode_url, encode_url_nopad, decode_url, decode_url_str)
use std.rt (heap_live_count, to_u8)

fn run_b64() io fails String -> Unit {{
  /* RFC 4648 vectors */
  assert encode_str("") == ""
  assert encode_str("f") == "Zg=="
  assert encode_str("fo") == "Zm8="
  assert encode_str("foo") == "Zm9v"
  assert encode_str("foob") == "Zm9vYg=="
  assert encode_str("fooba") == "Zm9vYmE="
  assert encode_str("foobar") == "Zm9vYmFy"

  assert decode_str("")? == ""
  assert decode_str("Zg==")? == "f"
  assert decode_str("Zm8=")? == "fo"
  assert decode_str("Zm9v")? == "foo"
  assert decode_str("Zm9vYg==")? == "foob"
  assert decode_str("Zm9vYmE=")? == "fooba"
  assert decode_str("Zm9vYmFy")? == "foobar"

  /* Full 0..255 binary round-trip cross-checked against Python base64 */
  var all_b: Bytes = Bytes.empty()
  var i = 0
  while i < 256 {{
    (inout all_b).push(to_u8(i))
    i += 1
  }}
  let enc_s = encode(all_b)
  assert enc_s == "{exp_std}"
  let dec_s = decode(enc_s)?
  assert dec_s.len() == 256usize
  var j = 0usize
  while j < 256usize {{
    assert dec_s[j] == all_b[j]
    j += 1usize
  }}

  /* URL-safe padded & unpadded */
  let enc_u = encode_url(all_b)
  assert enc_u == "{exp_url}"
  let enc_unp = encode_url_nopad(all_b)
  assert enc_unp == "{exp_url_nopad}"
  let dec_u1 = decode_url(enc_u)?
  let dec_u2 = decode_url(enc_unp)?
  assert dec_u1.len() == 256usize && dec_u2.len() == 256usize
  assert dec_u1[251usize] == 251u8 && dec_u2[255usize] == 255u8
  assert decode_url_str("Zm9vYmFy")? == "foobar"

  /* Strict invalid input rejection */
  assert decode("a").is_err()
  assert decode("abc").is_err()
  assert decode("ab!d").is_err()
  assert decode("=AAA").is_err()
  assert decode("AA=A").is_err()
  assert decode("====").is_err()
  assert decode("Zh==").is_err()    /* non-zero trailing pad bits */
  assert decode("ab-d").is_err()    /* URL char in standard mode */
  assert decode_url("ab+d").is_err() /* standard char in URL mode */
  assert decode_url("a").is_err()
  assert decode_url("AA=").is_err()

  print("base64-ok")
}}

fn main() io fails String -> Unit {{
  run_b64()?
  assert heap_live_count() == 0
}}
""",
            check_zero_libc=True,
        )
        check(
            err is None and rr.stdout.strip() == "base64-ok",
            "std.base64 RFC 4648 + full 256B binary + URL-safe + strict error rejection (0 leaks, zero-libc)",
            err or repr(rr.stdout),
        )

        # =====================================================================
        # 8. std.uuid (v4 via getrandom 318, v7 via Unix ms + getrandom, parse/validate)
        # =====================================================================
        print("\n=== 8. std.uuid (v4 getrandom, v7 timestamp+getrandom, format/parse/validate) ===")

        t_before_ms = int(time.time() * 1000)
        rr, err = build_and_run(td, "uuid_test", """module uuid_test
use std.uuid (Uuid, v4, v7, parse, is_valid)
use std.time (sleep_ms)
use std.rt (heap_live_count)

fn run_uuid() io fails String -> Unit {
  /* 8a. Generate 32 v4 UUIDs: version=4, variant=2, canonical format, all unique, parse round-trip */
  var seen = List[String]()
  var i = 0
  while i < 32 {
    let u = v4()
    assert u.version() == 4u8
    assert u.variant() == 2u8
    let s = u.to_string()
    assert s.len() == 36usize
    assert is_valid(s)
    let p = parse(s)?
    assert u.eq(p)
    let bs = u.to_bytes()
    assert bs.len() == 16usize
    let fb = Uuid.from_bytes(bs)?
    assert u.eq(fb)
    var dup = false
    var j = 0usize
    while j < seen.len() {
      if seen[j] == s {
        dup = true
      }
      j += 1usize
    }
    assert !dup
    seen.push(s)
    i += 1
  }

  /* 8b. Generate v7 UUIDs across 5ms sleep: version=7, variant=2, real Unix ms timestamp, sortable */
  let u7a = v7()
  sleep_ms(5u64)
  let u7b = v7()
  assert u7a.version() == 7u8 && u7a.variant() == 2u8
  assert u7b.version() == 7u8 && u7b.variant() == 2u8
  assert u7b.timestamp_ms() >= u7a.timestamp_ms()
  let s7a = u7a.to_string()
  let s7b = u7b.to_string()
  assert is_valid(s7a) && is_valid(s7b)
  assert parse(s7a)?.eq(u7a)
  assert parse(s7b)?.eq(u7b)

  /* 8c. Case-insensitive parse + canonical lowercase format + invalid rejection */
  let up = parse("550E8400-E29B-41D4-A716-446655440000")?
  assert up.to_string() == "550e8400-e29b-41d4-a716-446655440000"
  assert up.version() == 4u8 && up.variant() == 2u8
  assert Uuid.nil().to_string() == "00000000-0000-0000-0000-000000000000"

  assert !is_valid("")
  assert !is_valid("550e8400-e29b-41d4-a716-44665544000")
  assert !is_valid("550e8400e29b41d4a716446655440000")
  assert !is_valid("550e8400-e29b-41d4-a716-44665544000g")
  assert parse("not-a-uuid").is_err()
  assert parse("550e8400_e29b-41d4-a716-446655440000").is_err()

  print("uuid-ok:" + String.from_u64(u7a.timestamp_ms()) + ":" + String.from_u64(u7b.timestamp_ms()) + ":" + seen[0] + ":" + s7a)
}

fn main() io fails String -> Unit {
  run_uuid()?
  assert heap_live_count() == 0
}
""", check_zero_libc=True)
        t_after_ms = int(time.time() * 1000)
        if err is not None:
            fail("std.uuid build/run", err)
        else:
            parts = rr.stdout.strip().split(":")
            ts_a = int(parts[1])
            ts_b = int(parts[2])
            ts_ok = (t_before_ms - 5000) <= ts_a <= ts_b <= (t_after_ms + 5000)
            check(
                parts[0] == "uuid-ok" and ts_ok and len(parts[3]) == 36 and len(parts[4]) == 36,
                f"std.uuid v4 & v7 (getrandom+timestamp), format/parse/validate (0 leaks, zero-libc, v7_ms={ts_a})",
                repr(rr.stdout),
            )

        # =====================================================================
        # 9. Per-thread allocator caches: cross-thread frees, exact live counts,
        #    and double-free detection on the multi-threaded fast path
        # =====================================================================
        print("\n=== 9. Multi-threaded allocator caches ===")
        rr, err = build_and_run(td, "mt_alloc_cache", """module mt_alloc_cache
use std.thread (Thread, SyncChannel)
use std.rt (heap_live_count, heap_alloc_count, heap_free_count, to_int)

fn churn(seed: Int) -> Int {
  var total = 0
  var i = 0
  while i < 20000 {
    /* Every slab class from 16 B to 2 KiB, plus a large block now and then. */
    var s = "k" + String.from_int(seed * 100000 + i)
    var width = (i % 9) * 37
    while width > 0 {
      s = s + "x"
      width -= 1
    }
    if i % 1000 == 0 {
      var big: List[Int] = List.empty()
      var j = 0
      while j < 600 {
        big.push(j)
        j += 1
      }
      total += to_int(big.len())
    }
    total += to_int(s.len())
    i += 1
  }
  total
}

fn main() io -> Unit {
  let ch: SyncChannel[String] = SyncChannel.new(64usize)
  var workers: List[Thread] = List.empty()
  for t in 0..8 {
    workers.push(Thread.start(fn() -> Int { churn(t) }))
  }
  /* Producers allocate, main frees: blocks migrate between thread caches. */
  var producers: List[Thread] = List.empty()
  for t in 0..4 {
    producers.push(Thread.start(fn() -> Int {
      var i = 0
      while i < 5000 {
        let _ = ch.send("msg-" + String.from_int(t) + "-" + String.from_int(i))
        i += 1
      }
      0
    }))
  }
  var got = 0
  var bytes = 0usize
  while got < 20000 {
    match ch.recv() {
      .some(m) {
        bytes += m.len()
        got += 1
      }
      .none { break }
    }
  }
  var sum = 0
  for w in workers { sum += w.join() }
  for p in producers { let _ = p.join() }
  ch.close()
  print("mt-alloc:" + String.from_int(got) + ":" + String.from_int(sum))
  let live = heap_live_count()
  assert heap_alloc_count() == heap_free_count() + live
}
""")
        if err is not None:
            fail("thread allocator caches build/run", err)
        else:
            check(rr.stdout.startswith("mt-alloc:20000:"), "thread allocator caches: 12 threads, cross-thread frees, consistent counters", repr(rr.stdout))

        rr, err = build_and_run(td, "mt_alloc_leaks", """module mt_alloc_leaks
use std.thread (Thread)
use std.rt (heap_live_count, to_int)

fn work(n: Int) -> Int {
  var acc: List[String] = List.empty()
  var i = 0
  while i < n {
    acc.push("v" + String.from_int(i))
    if acc.len() > 50usize { acc = List.empty() }
    i += 1
  }
  to_int(acc.len())
}

fn run() io -> Int {
  var hs: List[Thread] = List.empty()
  for t in 0..6 { hs.push(Thread.start(fn() -> Int { work(3000 + t) })) }
  var total = 0
  for h in hs { total += h.join() }
  total
}

fn main() io -> Unit {
  let before = heap_live_count()
  let total = run()
  let delta = heap_live_count() - before
  print("live:" + String.from_int(to_int(delta)) + ":" + String.from_int(total))
}
""")
        if err is not None:
            fail("thread allocator live count build/run", err)
        else:
            check(rr.stdout.startswith("live:0:"), "thread allocator caches flush live counts at thread exit (0 leaks)", repr(rr.stdout))

        rr, err = build_and_run(td, "mt_double_free", """module mt_double_free
use std.thread (Thread)
use std.rt (heap_alloc, heap_free)

fn main() io -> Unit {
  let t = Thread.start(fn() -> Int { 1 })
  let _ = t.join()
  let p = unsafe { heap_alloc(24usize) }
  unsafe { heap_free(p) }
  unsafe { heap_free(p) }
  print("not reached")
}
""", expect_rc=None)
        detail = repr(rr.stdout if rr else err)
        check(rr is not None and rr.returncode != 0 and "not reached" not in rr.stdout,
              "double free still traps after threads start", detail)

        rr, err = build_and_run(td, "regex_offset", r"""module regex_offset
use std.regex (Regex, Match)

fn main() io -> Unit {
  let s = "éabc abc"
  let re = Regex.compile("abc")
  let missing = Match(start: 99usize, end: 99usize, text: "")
  let first = re.find_at(s, 2usize).unwrap_or(missing)
  let second = re.find_at(s, first.end).unwrap_or(missing)
  assert first.start == 2usize && first.end == 5usize
  assert second.start == 6usize && second.end == 9usize && second.text == "abc"
  assert Regex.compile("^abc").find_at(s, 2usize).is_none()
  assert Regex.compile("\\babc").find_at("xabc abc", 1usize).unwrap_or(missing).start == 5usize
  assert Regex.compile(".$").find_at("éé", 2usize).unwrap_or(missing).end == 4usize
  assert Regex.compile("$").find_at(s, 9usize).unwrap_or(missing).start == 9usize
  assert re.find_at(s, 1usize).is_none()
  assert re.find_at(s, 10usize).is_none()
  assert Regex.compile("[").find_at(s, 0usize).is_none()
  // ASCII classes can use the fixed-width scan after a nonzero offset.
  // The offset is absolute and must still be a UTF-8 character boundary.
  let range = Regex.compile("[a-z]{3}")
  let tail = range.find_at(s, 3usize).unwrap_or(missing)
  assert tail.start == 6usize && tail.end == 9usize && tail.text == "abc"
  assert range.find_at(s, 1usize).is_none() && range.find_at(s, 7usize).is_none()
  assert range.find_at(s, s.len()).is_none() && range.find_at(s, USize.max).is_none()
  assert Regex.compile("[ac]").find_at(s, 3usize).unwrap_or(missing).start == 4usize
  assert Regex.compile("^[a-z]").find_at(s, 2usize).is_none()
  assert Regex.compile("[a-z]{3}$").find_at(s, 2usize).unwrap_or(missing).start == 6usize
  let both = Regex.compile("^[ab]{2}$")
  assert both.find_at("ab", 0usize).unwrap_or(missing).end == 2usize
  assert both.find_at("aab", 1usize).is_none() && both.find_at("aab", 0usize).is_none()
  assert Regex.compile("[α-ω]").find_at("éβ", 2usize).unwrap_or(missing).text == "β"
  print("offset-ok")
}
""")
        check(err is None and rr.stdout.strip() == "offset-ok",
              "std.regex find_at preserves UTF-8, anchors and original offsets", err or repr(rr.stdout))

        rr, err = build_and_run(td, "regex_lines", """module regex_lines
use std.regex (Regex)
use std.rt (str_ptr, str_len, to_int)

fn count(pat: String, text: String) -> Int {
  var m = match Regex.compile(pat).matcher() { .ok(v) { v } .err(_) { return -99 } }
  unsafe { (inout m).count_matching_lines_raw(str_ptr(text), str_len(text), -1) }
}

fn first(pat: String, text: String) -> Int {
  var m = match Regex.compile(pat).matcher() { .ok(v) { v } .err(_) { return -99 } }
  let at = unsafe { (inout m).first_matching_line_raw(str_ptr(text), str_len(text)) }
  to_int(at)
}

fn main() io -> Unit {
  // The first candidate has a matching last byte but fails in the middle.
  // The valid run starts immediately after that mismatch and overlaps it.
  let digits = Regex.compile("[0-9]{4}")
  let input = "12x34\np12x34567 8901\n2345"
  let run = digits.find(input) else panic("missing overlapping run")
  assert run.start == 10usize && run.end == 14usize && run.text == "3456"
  assert first("[0-9]{4}", input) == 6
  assert count("[0-9]{4}", input) == 2
  assert count("[0-9]{4}", "123\n456\n") == 0
  assert count("[0-9]", "\n1\n23\n") == 2
  assert count("[0-9]{4}", "123x4567") == 1
  // The last possible start can be an immediate hit, a miss or the
  // first hit after an out-of-range byte. Include unterminated tails.
  assert count("[0-9]", "x") == 0
  assert count("[0-9]{4}", "123") == 0
  assert count("[0-9]{4}", "x123") == 0
  assert count("[0-9]{4}", "1234\nx5678\nabc\n1234") == 3
  assert first("[0-9]{4}", "123\nx5678") == 4
  // Exact-width class runs can skip to two LF boundaries. Short lines
  // between them never form a match, even if the class includes LF.
  let exact = "^[a-z_]{3}$"
  assert count(exact, "abc\n_\nd\nxyz\nab_\\r\n___") == 3
  assert first(exact, "\na\nb\n___\n") == 5
  assert count("^[a-z\\n]{3}$", "\na\nb\nabc\n") == 1
  assert count("^[0-9]$", "\n1\n22\n3") == 2
  assert first("^[a-z_]{16}$", "wrong width\nabcdefghijklmnop\n") == 12
  assert first("^[0-9]{2}", "x34\n12x") == 4 && first("[0-9]{2}$", "x34\n12x") == 0
  assert first(exact, "longer\na_b") == 7
  assert count(exact, "abc") == 1 && count(exact, "xabc") == 0
  let tail = digits.find("x1234") else panic("missing final run")
  assert tail.start == 1usize && tail.end == 5usize
  var limited = digits.matcher() else panic("matcher")
  unsafe {
    assert (inout limited).count_matching_lines_raw(str_ptr(input), str_len(input), 0) == 0
    assert (inout limited).count_matching_lines_raw(str_ptr(input), str_len(input), 1) == 1
  }
  let text = "abc\nxabc\n  abcdefgh\nzz\n\nend"
  print(String.from_int(count("^abc", text)) + ",")
  print(String.from_int(count("abc", text)) + ",")
  print(String.from_int(count("^[ ]{0,8}[a-z]{8}", text)) + ",")
  print(String.from_int(count("c$", text)) + ",")
  print(String.from_int(count("^$", text)) + ",")
  print(String.from_int(count("end$", text)) + ",")
  print(String.from_int(first("zz", text)) + ",")
  print(String.from_int(first("nope", text)) + ",")
  print(String.from_int(count("[]a]b", "ab\n]b\nxb\n")) + ",")
  print(String.from_int(count("[^]a]b", "ab\n]b\nxb\n")) + ",")
  var m = match Regex.compile("^ab").matcher() { .ok(v) { v } .err(_) { return } }
  let hit = m.is_match("abzzzzzzzz")
  let miss = m.is_match("xab")
  let verdict = if hit && !miss { "anchored-ok" } else { "anchored-bad" }
  print(verdict)
}
""")
        if err is not None:
            fail("std.regex line scanning build/run", err)
        else:
            check(rr.stdout.replace("\n", "") == "1,3,1,2,1,1,20,27,2,1,anchored-ok",
                  "std.regex line scanning (anchors, empty lines, dead-state skip, leading ] in class)", repr(rr.stdout))

        f_reg = os.path.join(td, "not_a_dir.txt")
        with open(f_reg, "w") as fh:
            fh.write("regular-file")
        ok_nested = os.path.join(td, "ok_mkdir_nested", "a", "b")
        hidden = os.path.join(td, ".hidden")
        os.makedirs(os.path.join(hidden, "inside"))
        alias = os.path.join(td, "alias")
        os.symlink(".hidden/inside", alias)
        broken = os.path.join(td, "broken")
        os.symlink("absent", broken)
        oversized = f_reg + "/component" * 500

        rr, err = build_and_run(td, "stdlib_batch4", rf"""module stdlib_batch4
use std.regex (Regex)
use std.cli (CliApp)
use std.fs (mkdir_all, is_dir)
use std.json (parse)
use std.url (percent_decode)
use std.time (monotonic_ms)
use std.rt (to_u64)

fn rep_a(n: USize) -> String {{
  var b: Bytes = Bytes.empty()
  var i: USize = 0usize
  while i < n {{
    (inout b).push(97u8)
    i += 1usize
  }}
  String.from_bytes(b)
}}

fn find_span(pat: String, text: String) -> String {{
  let rx = match Regex.try_compile(pat) {{
    .ok(r) {{ r }}
    .err(_) {{ return "ERR" }}
  }}
  match rx.find(text) {{
    .some(m) {{ String.from_u64(to_u64(m.start)) + ":" + String.from_u64(to_u64(m.end)) }}
    .none {{ "NONE" }}
  }}
}}

fn test_regex() io -> Int {{
  /* R1: linear-time Pike-VM (no catastrophic backtracking on a*b vs 8000 'a's) */
  let mut_a = rep_a(8000usize)
  let t0 = monotonic_ms()
  let r_ab = Regex.compile("a*b")
  if r_ab.is_match(mut_a) {{ return 1 }}
  let dt = monotonic_ms() - t0
  if dt > 3000u64 {{ return 2 }}
  if find_span("a*b", rep_a(2000usize) + "b") != "0:2001" {{ return 3 }}

  /* R2: escapes \r, \f, \v, \0, \xHH, \D, \W, \S, \b, \B, unknown escape error */
  if find_span("\\r\\n", "hi\r\nthere") != "2:4" {{ return 4 }}
  if find_span("\\x41\\x7a", "--Az--") != "2:4" {{ return 5 }}
  if find_span("\\D+", "123ab4") != "3:5" {{ return 6 }}
  if find_span("\\W+", "ab_!@c") != "3:5" {{ return 7 }}
  if find_span("\\S+", "  ok ") != "2:4" {{ return 8 }}
  if find_span("\\bfoo\\b", "x foo y") != "2:5" {{ return 9 }}
  if find_span("\\bfoo\\b", "foobar") != "NONE" {{ return 10 }}
  if find_span("\\Bbar", "foobar") != "3:6" {{ return 11 }}
  if find_span("\\Bbar", "bar") != "NONE" {{ return 12 }}
  if !Regex.try_compile("\\q").is_err() {{ return 13 }}

  /* R3: UTF-8 codepoint semantics for '.', negated classes, and Unicode ranges */
  if !Regex.compile("^.$").is_match("é") {{ return 14 }}
  if find_span("[^a]", "aé") != "1:3" {{ return 15 }}
  if !Regex.compile("^[α-ω]+$").is_match("αβγ") {{ return 16 }}
  if Regex.compile("^[α-ω]+$").is_match("abc") {{ return 17 }}

  /* R4: leftmost-first alternation, lazy quantifiers, {{,m}}, leading ], syntax errors */
  if find_span("a|ab", "ab") != "0:1" {{ return 18 }}
  if find_span("a*?", "aaa") != "0:0" {{ return 19 }}
  if find_span("a+?", "aaa") != "0:1" {{ return 20 }}
  if find_span("a??", "a") != "0:0" {{ return 21 }}
  if find_span("a{{,2}}", "aaaa") != "0:2" {{ return 22 }}
  if find_span("[]a]+", "]a]b") != "0:3" {{ return 23 }}
  if !Regex.try_compile("*a").is_err() {{ return 24 }}
  if !Regex.try_compile("[z-a]").is_err() {{ return 25 }}
  if !Regex.try_compile("a{{4,2}}").is_err() {{ return 26 }}
  if !Regex.try_compile("(abc").is_err() {{ return 27 }}
  if !Regex.try_compile("abc)").is_err() {{ return 28 }}
  0
}}

fn mk_app() -> CliApp {{
  var app = CliApp.new("tool", "desc")
  (inout app).flag("verbose", "v", "verbose")
  (inout app).flag("force", "f", "force")
  (inout app).option("out", "o", "a.out", "output")
  app
}}

fn vec1(a: String) -> List[String] {{
  var v: List[String] = List.empty()
  (inout v).push(a)
  v
}}

fn vec2(a: String, b: String) -> List[String] {{
  var v = vec1(a)
  (inout v).push(b)
  v
}}

fn vec3(a: String, b: String, c: String) -> List[String] {{
  var v = vec2(a, b)
  (inout v).push(c)
  v
}}

fn test_cli() -> Int {{
  let app = mk_app()
  /* `--` terminator */
  match app.try_parse(vec3("--", "-v", "pos")) {{
    .err(_) {{ return 30 }}
    .ok(m) {{
      let ps = m.positionals()
      if m.has_flag("verbose") || ps.len() != 2usize || ps[0] != "-v" {{ return 31 }}
    }}
  }}
  /* `--flag=false` and `--flag=true` */
  match app.try_parse(vec2("--verbose=false", "f.txt")) {{
    .err(_) {{ return 32 }}
    .ok(m) {{
      if m.has_flag("verbose") || m.positionals().len() != 1usize {{ return 33 }}
    }}
  }}
  match app.try_parse(vec1("--verbose=true")) {{
    .err(_) {{ return 34 }}
    .ok(m) {{
      if !m.has_flag("verbose") {{ return 35 }}
    }}
  }}
  /* Clustered short flags `-vf` and attached short option `-ofile.txt` + `-vo bar.txt` */
  match app.try_parse(vec2("-vf", "in.swt")) {{
    .err(_) {{ return 36 }}
    .ok(m) {{
      if !m.has_flag("verbose") || !m.has_flag("force") || m.positionals().len() != 1usize {{ return 37 }}
    }}
  }}
  match app.try_parse(vec2("-oout.bin", "in.swt")) {{
    .err(_) {{ return 38 }}
    .ok(m) {{
      if m.get_option("out") != "out.bin" || m.positionals().len() != 1usize {{ return 39 }}
    }}
  }}
  match app.try_parse(vec2("-vo", "next.bin")) {{
    .err(_) {{ return 40 }}
    .ok(m) {{
      if !m.has_flag("verbose") || m.get_option("out") != "next.bin" {{ return 41 }}
    }}
  }}
  /* Unknown flags, missing values, and invalid bools rejected */
  if !app.try_parse(vec1("--verbsoe")).is_err() {{ return 42 }}
  if !app.try_parse(vec1("-x")).is_err() {{ return 43 }}
  if !app.try_parse(vec1("--out")).is_err() {{ return 44 }}
  if !app.try_parse(vec1("--verbose=maybe")).is_err() {{ return 45 }}
  let m_bad = app.parse(vec1("--unknown"))
  if !m_bad.has_error() {{ return 46 }}
  0
}}

fn test_fs_and_json() io -> Int {{
  /* F1: mkdir_all must fail when target is an existing regular file */
  if !mkdir_all("{f_reg}").is_err() {{ return 50 }}
  if !mkdir_all("{f_reg}/child").is_err() {{ return 51 }}
  if mkdir_all("{ok_nested}").is_err() {{ return 52 }}
  if mkdir_all("{ok_nested}").is_err() {{ return 53 }}
  if !is_dir("{ok_nested}") {{ return 54 }}
  /* Resolve links before .. and create even the components traversed by .. */
  if mkdir_all("{alias}/created/../sibling//leaf/").is_err() {{ return 57 }}
  if !is_dir("{hidden}/inside/created") || !is_dir("{hidden}/inside/sibling/leaf") {{ return 58 }}
  if mkdir_all("{alias}/../other").is_err() || !is_dir("{hidden}/other") {{ return 59 }}
  if !mkdir_all("{broken}/child").is_err() {{ return 60 }}
  if mkdir_all("{alias}").is_err() || mkdir_all("").is_err() {{ return 61 }}
  match mkdir_all("{oversized}") {{
    .ok(_) {{ return 62 }}
    .err(e) {{ if e.message != "mkdir failed: {f_reg}" {{ return 63 }} }}
  }}

  /* J1: String.json_quote replaces ill-formed UTF-8 bytes with \ufffd so output is valid JSON */
  let raw_bad = percent_decode("ok%FF%C3(end")
  let quoted = "{{\"v\":" + raw_bad.json_quote() + "}}"
  if !quoted.contains("\\ufffd") {{ return 55 }}
  match parse(quoted) {{
    .err(_) {{ return 56 }}
    .ok(_) {{}}
  }}
  0
}}

fn main() io -> Unit {{
  let r1 = test_regex()
  if r1 != 0 {{ print("FAIL:" + String.from_int(r1)); return }}
  let r2 = test_cli()
  if r2 != 0 {{ print("FAIL:" + String.from_int(r2)); return }}
  let r3 = test_fs_and_json()
  if r3 != 0 {{ print("FAIL:" + String.from_int(r3)); return }}
  print("BATCH4_OK")
}}
""")
        if err is not None:
            fail("stdlib batch4 audit regressions build/run", err)
        else:
            check(rr.stdout.strip() == "BATCH4_OK",
                  "stdlib batch4 regressions (Pike-VM linear time, regex UTF-8/escapes/lazy, std.cli POSIX/GNU, mkdir_all EEXIST file, json_quote UTF-8)",
                  repr(rr.stdout))

    print(f"\n=== Summary: {PASS} passed, {FAIL} failed ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
