"""Verify zero-libc slab allocator optimizations on x86-64 Linux:
1. Exact zero-initialization with direct and repeated stores across all slab classes (16..2048)
   and large cached mmap blocks (4 KiB..520 KiB), in both single-threaded and
   multi-threaded builds.
2. Kernel-zeroed fresh-carved block (`0xdeadf00e`) zero-init on both TLS fast pop
   and global slab freelist pop after thread exit.
3. Double-free guards still trap for single-threaded slab/large, multi-threaded
   TLS dirty (`0xdeadf00d`), and fresh-carved (`0xdeadf00e`) blocks.
4. Producer-consumer multi-threaded stress (4 producers, 4 consumers,
   > TLS_CACHE_CAP * 8 blocks per class) exercising TLS half-drain under normal,
   `--check-leaks`, and `--race` modes with zero leaks and exact heap accounting.
5. `examples/hello --release --strip --no-cache` binary size invariants
    (840 B x86-64, 792 B AArch64).
6. First-page slab boundaries, reuse across a refill, and data limits.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile

from elf_checks import PF_R, PF_W, PF_X, PT_LOAD, assert_zero_libc_pie, parse_elf64


ROOT = Path(__file__).resolve().parents[1]

ALLOCATION_CHECKS = r'''fn check_all_zero(p: RawPtr, n: USize) unsafe -> Unit {
  var i = 0usize
  while i + 8usize <= n {
    assert load_u64(p, i) == 0u64
    i += 8usize
  }
  while i < n {
    assert load_u8(p, i) == 0u8
    i += 1usize
  }
}

fn poison_all(p: RawPtr, n: USize, seed: USize) unsafe -> Unit {
  var i = 0usize
  while i < n {
    let b = to_u8(((i * 37usize + seed * 13usize + 17usize) & 255usize) | 1usize)
    store_u8(p, i, b)
    i += 1usize
  }
}

// Compare each requested size with its independently rounded class.
// Reuse a fully dirtied block so a partial clear cannot mask a stale tail.
fn check_slab_sizes() {
  for n in 0usize..2049usize {
    var width = 16usize
    if n > 16usize && n <= 24usize {
      width = 24usize
    } else {
      while width < n { width *= 2usize }
    }
    let bytes = if n == 0usize { 16usize } else { n }
    unsafe {
      let p = heap_alloc(width)
      poison_all(p, width, n)
      let expected = int_from_ptr(p)
      heap_free(p)
      let q = heap_alloc(n)
      assert int_from_ptr(q) == expected
      check_all_zero(q, bytes)
      heap_free(q)
    }
  }
}

// Keep live neighbors around a dirtied block while reusing the same
// class. A short clear must initialize the tail and stop at the boundary.
fn check_neighbor_blocks() {
  for n in [16usize, 32usize, 64usize, 128usize, 256usize] {
    unsafe {
      let left = heap_alloc(n)
      let block = heap_alloc(n)
      let right = heap_alloc(n)
      store_u8(left, n - 1usize, 17u8)
      store_u8(right, 0usize, 93u8)
      let original = int_from_ptr(block)
      poison_all(block, n, n)
      heap_free(block)
      let reused = heap_alloc(n)
      assert int_from_ptr(reused) == original
      check_all_zero(reused, n)
      assert load_u8(left, n - 1usize) == 17u8 && load_u8(right, 0usize) == 93u8
      heap_free(right)
      heap_free(reused)
      heap_free(left)
    }
  }
}

test "a reused mapping clears every tail and a later larger request" {
  let base_live = heap_live_count()
  let full = 8176usize
  for tail in 0usize..8usize {
    let short = 4096usize + tail
    unsafe {
      let block = heap_alloc(full)
      let addr = int_from_ptr(block)
      poison_all(block, full, tail)
      heap_free(block)

      let middle = heap_alloc(short)
      assert int_from_ptr(middle) == addr
      check_all_zero(middle, short)
      poison_all(middle, short, tail + 1usize)
      heap_free(middle)

      let whole = heap_alloc(full)
      assert int_from_ptr(whole) == addr
      check_all_zero(whole, full)
      heap_free(whole)
    }
  }
  assert heap_live_count() == base_live
}

fn check_mapping_bin(width: USize, small: USize, large: USize) {
  let base_live = heap_live_count()
  let victim = width / 2usize - 1usize
  unsafe {
    // The smallest mapping is in the middle, so
    // replacing the first or last slot unconditionally would lose a fit.
    var ptrs: List[USize] = List.empty()
    for i in 0usize..width {
      let size = if i == victim { small } else { small + 4096usize }
      (inout ptrs).push(int_from_ptr(heap_alloc(size)))
    }
    let big = heap_alloc(large)
    let addr = int_from_ptr(big)
    poison_all(big, large, 7usize)
    for p in ptrs { heap_free(ptr_from_int(p)) }
    heap_free(big)
    // A smaller request must get the replacement at its original base.
    // Keep all blocks live to catch accidental aliasing or a duplicate slot.
    var live: List[USize] = List.empty()
    for i in 0usize..width {
      let block = heap_alloc(small)
      let expected = if i == victim { addr } else { ptrs[i] }
      assert int_from_ptr(block) == expected
      check_all_zero(block, small)
      (inout live).push(int_from_ptr(block))
    }
    for p in live { heap_free(ptr_from_int(p)) }
    let whole = heap_alloc(large)
    assert int_from_ptr(whole) == addr
    check_all_zero(whole, large)
    heap_free(whole)
  }
  assert heap_live_count() == base_live
}
'''

SINGLE_THREAD_PROGRAM = r'''module main

use std.rt (
  heap_alloc, heap_free, heap_live_count, heap_alloc_count, heap_free_count,
  int_from_ptr, ptr_from_int, load_u8, load_u64, store_u8, to_u8
)

''' + ALLOCATION_CHECKS + r'''
test "single-threaded slab classes and boundaries zeroing" {
  let base_live = heap_live_count()
  let classes: [USize; 8] = [16usize, 32usize, 64usize, 128usize, 256usize, 512usize, 1024usize, 2048usize]
  for c in 0usize..8usize {
    let sz = classes[c]
    unsafe {
      let p1 = heap_alloc(sz)
      check_all_zero(p1, sz)
      poison_all(p1, sz, c + 1usize)
      let addr1 = int_from_ptr(p1)
      heap_free(p1)

      let p2 = heap_alloc(sz)
      assert int_from_ptr(p2) == addr1
      check_all_zero(p2, sz)
      poison_all(p2, sz, c + 101usize)
      heap_free(p2)

      let p3 = heap_alloc(sz)
      assert int_from_ptr(p3) == addr1
      check_all_zero(p3, sz)
      heap_free(p3)
    }
  }

  check_slab_sizes()
  check_neighbor_blocks()
  assert heap_live_count() == base_live
  assert heap_alloc_count() == heap_free_count()
}

test "single-threaded large cached blocks rep stosq zeroing" {
  let base_live = heap_live_count()
  let sizes: [USize; 12] = [
    2049usize, 4080usize, 4081usize, 4096usize, 8176usize, 8192usize,
    12272usize, 16368usize, 32768usize, 65536usize, 131072usize, 262128usize
  ]
  for idx in 0usize..12usize {
    let sz = sizes[idx]
    unsafe {
      let p1 = heap_alloc(sz)
      check_all_zero(p1, sz)
      poison_all(p1, sz, idx + 7usize)
      let addr1 = int_from_ptr(p1)
      heap_free(p1)

      // The matching bin or large slot must reuse addr1 and zero the payload.
      let p2 = heap_alloc(sz)
      assert int_from_ptr(p2) == addr1
      check_all_zero(p2, sz)
      poison_all(p2, sz, idx + 77usize)
      heap_free(p2)

      let p3 = heap_alloc(sz)
      assert int_from_ptr(p3) == addr1
      check_all_zero(p3, sz)
      heap_free(p3)
    }
  }

  // Reuse a larger cached block (393200B -> 393216B mapping, larger than the 262144B block
  // currently sitting in BSS_LARGE_PTR) for a smaller request (262128B -> 262144B mapping).
  unsafe {
    let big = heap_alloc(393200usize)
    check_all_zero(big, 393200usize)
    poison_all(big, 393200usize, 99usize)
    let big_addr = int_from_ptr(big)
    heap_free(big)

    let smaller = heap_alloc(262128usize)
    assert int_from_ptr(smaller) == big_addr
    check_all_zero(smaller, 262128usize)
    heap_free(smaller)
  }
  assert heap_live_count() == base_live
  assert heap_alloc_count() == heap_free_count()
}

test "a full serial mapping bin evicts its smallest block" {
  check_mapping_bin(4usize, 65520usize, 98288usize)
}

test "single-page mappings stay independent across cache refills and evictions" {
  let base = heap_live_count()
  let before = heap_alloc_count()
  unsafe {
    var slots = [0usize; 17]
    for i in 0usize..17usize {
      let p = heap_alloc(4080usize)
      check_all_zero(p, 4080usize)
      store_u8(p, 4079usize, to_u8(i + 1usize))
      slots[i] = int_from_ptr(p)
    }
    // Free enough pages to overflow the bin. Adjacent pages stay live.
    for i in 0usize..17usize {
      if i % 2usize == 0usize { heap_free(ptr_from_int(slots[i])) }
    }
    for i in 0usize..17usize {
      if i % 2usize == 0usize {
        let p = heap_alloc(2049usize)
        check_all_zero(p, 2049usize)
        store_u8(p, 2048usize, to_u8(i + 1usize))
        slots[i] = int_from_ptr(p)
      }
    }
    for i in 0usize..17usize {
      let p = ptr_from_int(slots[i])
      let last = if i % 2usize == 0usize { 2048usize } else { 4079usize }
      assert load_u8(p, last) == to_u8(i + 1usize)
      heap_free(p)
    }
  }
  assert heap_alloc_count() - before == 26u64
  assert heap_live_count() == base
}
'''

MULTI_THREAD_FRESH_PROGRAM = r'''module main

use std.rt (
  heap_alloc, heap_free, heap_live_count, heap_alloc_count, heap_free_count,
  int_from_ptr, ptr_from_int, load_u8, load_u64, store_u8, to_u8, to_usize
)
use std.thread (Thread)

''' + ALLOCATION_CHECKS + r'''
fn refill_slots(inout slots: [USize; 768], start: USize, end: USize, width: USize) {
  for i in start..end {
    unsafe {
      let p = heap_alloc(width)
      check_all_zero(p, width)
      store_u8(p, 0usize, to_u8(i))
      store_u8(p, width - 1usize, to_u8(i / 256usize + 1usize))
      slots[i] = int_from_ptr(p)
    }
  }
}

fn release_slots(ref slots: [USize; 768], start: USize, end: USize, width: USize) {
  for i in start..end {
    unsafe {
      let p = ptr_from_int(slots[i])
      assert load_u8(p, 0usize) == to_u8(i)
      assert load_u8(p, width - 1usize) == to_u8(i / 256usize + 1usize)
      heap_free(p)
    }
  }
}

test "refill after popping past a split keeps live blocks out of later transfers" {
  let before = heap_live_count()
  let result = Thread.start(fn() -> Int {
    check_slab_sizes()
    check_neighbor_blocks()
    var slots = [0usize; 768]
    for width in [16usize, 24usize, 32usize, 64usize, 128usize, 256usize, 512usize, 1024usize, 2048usize] {
      refill_slots(inout slots, 0usize, 768usize, width)
      // Keep the old split live, fill past the cap with different
      // blocks and request enough to take back several entire batches.
      release_slots(slots, 0usize, 209usize, width)
      refill_slots(inout slots, 0usize, 196usize, width)
      release_slots(slots, 209usize, 768usize, width)
      refill_slots(inout slots, 196usize, 768usize, width)
      release_slots(slots, 0usize, 768usize, width)
    }
    0
  }).join()
  assert result == 0
  assert heap_live_count() == before
}

fn worker_fresh_and_dirty(worker_id: Int) -> Int {
  let classes: [USize; 8] = [16usize, 32usize, 64usize, 128usize, 256usize, 512usize, 1024usize, 2048usize]
  var checked = 0
  for c in 0usize..8usize {
    let sz = classes[c]
    var ptrs: List[USize] = List.empty()
    // Allocate 200 blocks without freeing first: carves fresh runs (0xdeadf00e)
    // and pops them through emit_tls_alloc_fast (must clear [block+0..8] next ptr).
    for k in 0usize..200usize {
      unsafe {
        let p = heap_alloc(sz)
        check_all_zero(p, sz)
        poison_all(p, sz, to_usize(worker_id) * 1000usize + c * 200usize + k + 1usize)
        (inout ptrs).push(int_from_ptr(p))
      }
      checked += 1
    }
    for k in 0usize..200usize {
      unsafe { heap_free(ptr_from_int(ptrs[k])) }
    }
    // Reallocate 200 dirty (0xdeadf00d) blocks through emit_tls_alloc_fast.
    var ptrs2: List[USize] = List.empty()
    for k in 0usize..200usize {
      unsafe {
        let p = heap_alloc(sz)
        check_all_zero(p, sz)
        poison_all(p, sz, to_usize(worker_id) * 2000usize + c * 200usize + k + 3usize)
        (inout ptrs2).push(int_from_ptr(p))
      }
      checked += 1
    }
    for k in 0usize..200usize {
      unsafe { heap_free(ptr_from_int(ptrs2[k])) }
    }
  }
  checked
}

fn run_fresh_and_dirty() -> Int {
  var threads: List[Thread] = List.empty()
  for i in 0..4 {
    let id = i
    (inout threads).push(Thread.start(fn() -> Int { worker_fresh_and_dirty(id) }))
  }
  var total = 0
  for t in threads { total += t.join() }
  total
}

test "multi-threaded fresh-carved 0xdeadf00e and dirty TLS zeroing" {
  let base_live = heap_live_count()
  let total = run_fresh_and_dirty()
  assert total == 4 * 8 * 400
  assert heap_live_count() == base_live
  assert heap_alloc_count() == heap_free_count()
}

fn run_spliced_global() -> Int {
  // Exhaust the first one-block run and use only half the second.
  // Thread exit must transfer both dirty and untouched blocks.
  let t1 = Thread.start(fn() -> Int {
    let classes: [USize; 7] = [16usize, 32usize, 64usize, 128usize, 256usize, 512usize, 1024usize]
    for c in 0usize..7usize {
      let sz = classes[c]
      unsafe {
        let p = heap_alloc(sz)
        let q = heap_alloc(sz)
        check_all_zero(p, sz)
        check_all_zero(q, sz)
        poison_all(p, sz, c + 19usize)
        poison_all(q, sz, c + 29usize)
        heap_free(p)
        heap_free(q)
      }
    }
    1
  })
  assert t1.join() == 1

  // Thread 2 starts with empty TLS and pops all those spliced 0xdeadf00e and 0xdeadf00d
  // blocks straight from BSS_SLAB_FREE[c] in global _SW_alloc.
  let t2 = Thread.start(fn() -> Int {
    let classes: [USize; 7] = [16usize, 32usize, 64usize, 128usize, 256usize, 512usize, 1024usize]
    var count = 0
    for c in 0usize..7usize {
      let sz = classes[c]
      let run_n = (128usize >> c) + 1usize
      var ptrs: List[USize] = List.empty()
      for _ in 0usize..run_n {
        unsafe {
          let p = heap_alloc(sz)
          check_all_zero(p, sz)
          poison_all(p, sz, c + 41usize)
          (inout ptrs).push(int_from_ptr(p))
        }
        count += 1
      }
      for k in 0usize..run_n {
        unsafe { heap_free(ptr_from_int(ptrs[k])) }
      }
    }
    count
  })
  t2.join()
}

test "fresh-carved 0xdeadf00e spliced to global freelist at thread exit" {
  let base_live = heap_live_count()
  let popped = run_spliced_global()
  assert popped == 128 + 64 + 32 + 16 + 8 + 4 + 2 + 7
  assert heap_live_count() == base_live
  assert heap_alloc_count() == heap_free_count()
}

fn run_mt_large() -> Int {
  var threads: List[Thread] = List.empty()
  for i in 0..4 {
    let id = i
    (inout threads).push(Thread.start(fn() -> Int {
      let sizes: [USize; 6] = [4080usize, 8176usize, 16368usize, 32768usize, 65536usize, 131072usize]
      var count = 0
      for round in 0usize..4usize {
        for j in 0usize..6usize {
          let sz = sizes[j]
          unsafe {
            let p = heap_alloc(sz)
            check_all_zero(p, sz)
            poison_all(p, sz, to_usize(id) * 100usize + round * 10usize + j + 1usize)
            heap_free(p)
          }
          count += 1
        }
      }
      // Same bin (bin 2: [16384..32767]): reuse poisoned 28656B mapping for 16368B request.
      unsafe {
        let big = heap_alloc(28656usize)
        check_all_zero(big, 28656usize)
        poison_all(big, 28656usize, to_usize(id) + 500usize)
        heap_free(big)
        let small = heap_alloc(16368usize)
        check_all_zero(small, 16368usize)
        heap_free(small)
      }
      count + 2
    }))
  }
  var total = 0
  for t in threads { total += t.join() }
  total
}

test "multi-threaded large mapping bin reuse rep stosq zeroing" {
  let base_live = heap_live_count()
  let total = run_mt_large()
  assert total == 4 * 26
  assert heap_live_count() == base_live
  assert heap_alloc_count() == heap_free_count()
}

test "one- and two-page mappings share overflow capacity safely" {
  let before = heap_live_count()
  var slots = [0usize; 56]
  // Saturate the reserve with single pages. Two-page blocks need
  // space to replace them and can later satisfy either request.
  for n in [4080usize, 8176usize, 4080usize, 8176usize] {
    unsafe {
      for i in 0usize..56usize {
        let block = heap_alloc(n)
        check_all_zero(block, n)
        store_u8(block, n - 1usize, to_u8(i + 1usize))
        slots[i] = int_from_ptr(block)
      }
      for i in 0usize..56usize {
        let block = ptr_from_int(slots[i])
        assert load_u8(block, n - 1usize) == to_u8(i + 1usize)
        heap_free(block)
      }
      for i in 0usize..56usize {
        let block = heap_alloc(n)
        assert int_from_ptr(block) == slots[i]
        check_all_zero(block, n)
      }
      for p in slots { heap_free(ptr_from_int(p)) }
    }
  }
  assert heap_live_count() == before
}

test "a full threaded mapping bin evicts its smallest block" {
  check_mapping_bin(8usize, 262128usize, 393200usize)
}

test "bounded reuse across the half-megabyte mapping boundary" {
  let before = heap_live_count()
  unsafe {
    // A 512 KiB payload needs 129 pages including its header. Only six
    // entries may hold these. A 64-page request can use up to 128 pages.
    let big = 524288usize
    let half = 64usize * 4096usize - 16usize
    var saved = [0usize; 7]
    for i in 0usize..7usize {
      let block = heap_alloc(big)
      poison_all(block, big, i)
      saved[i] = int_from_ptr(block)
    }
    let larger = int_from_ptr(heap_alloc(130usize * 4096usize - 16usize))
    var smaller = [0usize; 2]
    for i in 0usize..2usize {
      let block = heap_alloc(128usize * 4096usize - 16usize)
      poison_all(block, half, i)
      smaller[i] = int_from_ptr(block)
    }
    for p in saved { heap_free(ptr_from_int(p)) }
    for p in smaller { heap_free(ptr_from_int(p)) }
    heap_free(ptr_from_int(larger))
    for p in smaller {
      let block = heap_alloc(half)
      assert int_from_ptr(block) == p
      check_all_zero(block, half)
    }
    for i in 0usize..6usize {
      let block = heap_alloc(big)
      assert int_from_ptr(block) == saved[i]
      check_all_zero(block, big)
    }
    let last = heap_alloc(130usize * 4096usize - 16usize)
    assert int_from_ptr(last) == larger
    heap_free(last)
    for i in 0usize..6usize { heap_free(ptr_from_int(saved[i])) }
    for p in smaller { heap_free(ptr_from_int(p)) }
  }
  assert heap_live_count() == before
}
'''

PRODUCER_CONSUMER_PROGRAM = r'''module main

use std.rt (
  heap_alloc, heap_free, heap_live_count, heap_alloc_count, heap_free_count,
  int_from_ptr, ptr_from_int, load_u8, store_u8, to_u8, to_u64, to_usize
)
use std.thread (Thread, AtomicInt, SyncChannel)

struct BlockMsg {
  ptr: USize
  sz: USize
  tag: U8
}

fn run_producer_consumer_class(sz: USize, per_prod: USize) -> Int {
  let ch: SyncChannel[BlockMsg] = SyncChannel.new(256usize)
  let remaining = AtomicInt.new(4)

  var producers: List[Thread] = List.empty()
  for p_id in 0..4 {
    let pid = p_id
    (inout producers).push(Thread.start(fn() -> Int {
      var sent = 0
      for k in 0usize..per_prod {
        let tag = to_u8(((to_usize(pid) * 31usize + sz + k + 1usize) & 255usize) | 1usize)
        unsafe {
          let p = heap_alloc(sz)
          assert load_u8(p, 0usize) == 0u8
          assert load_u8(p, sz - 1usize) == 0u8
          store_u8(p, 0usize, tag)
          store_u8(p, sz - 1usize, tag)
          assert ch.send(BlockMsg(ptr: int_from_ptr(p), sz: sz, tag: tag))
        }
        sent += 1
      }
      if remaining.fetch_add(-1) == 1 {
        ch.close()
      }
      sent
    }))
  }

  var consumers: List[Thread] = List.empty()
  for _ in 0..4 {
    (inout consumers).push(Thread.start(fn() -> Int {
      var freed = 0
      loop {
        let msg = ch.recv() else { break }
        unsafe {
          let p = ptr_from_int(msg.ptr)
          assert load_u8(p, 0usize) == msg.tag
          assert load_u8(p, msg.sz - 1usize) == msg.tag
          store_u8(p, 0usize, 0xA5u8)
          store_u8(p, msg.sz - 1usize, 0x5Au8)
          heap_free(p)
        }
        freed += 1
      }
      freed
    }))
  }

  var total_sent = 0
  for t in producers { total_sent += t.join() }
  var total_freed = 0
  for t in consumers { total_freed += t.join() }
  assert total_sent == total_freed
  total_freed
}

fn check_class(sz: USize) -> Unit {
  let base_live = heap_live_count()
  let before_allocs = heap_alloc_count()
  let before_frees = heap_free_count()

  // 4 producers x 600 = 2400 blocks (> TLS_CACHE_CAP * 8 = 2048 blocks) for this slab class.
  let expected = 4 * 600
  let moved = run_producer_consumer_class(sz, 600usize)
  assert moved == expected
  assert heap_live_count() == base_live
  assert heap_alloc_count() == heap_free_count()
  assert heap_alloc_count() - before_allocs >= to_u64(expected)
  assert heap_free_count() - before_frees >= to_u64(expected)
}

test "producer-consumer 4x4 half-drain class 16B" { check_class(16usize) }
test "producer-consumer 4x4 half-drain class 32B" { check_class(32usize) }
test "producer-consumer 4x4 half-drain class 64B" { check_class(64usize) }
test "producer-consumer 4x4 half-drain class 128B" { check_class(128usize) }
test "producer-consumer 4x4 half-drain class 256B" { check_class(256usize) }
test "producer-consumer 4x4 half-drain class 512B" { check_class(512usize) }
test "producer-consumer 4x4 half-drain class 1024B" { check_class(1024usize) }
test "producer-consumer 4x4 half-drain class 2048B" { check_class(2048usize) }
'''

PRODUCER_CONSUMER_FULL_POISON = r'''module main

use std.rt (
  heap_alloc, heap_free, heap_live_count, heap_alloc_count, heap_free_count,
  int_from_ptr, ptr_from_int, load_u8, load_u64, store_u8, to_u8, to_u64, to_usize
)
use std.thread (Thread, AtomicInt, SyncChannel)

struct BlockMsg {
  ptr: USize
  sz: USize
  tag: U8
}

fn check_all_zero(p: RawPtr, n: USize) unsafe -> Unit {
  var i = 0usize
  while i + 8usize <= n {
    assert load_u64(p, i) == 0u64
    i += 8usize
  }
  while i < n {
    assert load_u8(p, i) == 0u8
    i += 1usize
  }
}

fn poison_all(p: RawPtr, n: USize, tag: U8) unsafe -> Unit {
  var i = 0usize
  while i < n {
    store_u8(p, i, tag)
    i += 1usize
  }
}

fn run_full_poison(per_prod_per_class: USize) -> Int {
  let ch: SyncChannel[BlockMsg] = SyncChannel.new(512usize)
  let remaining = AtomicInt.new(4)

  var producers: List[Thread] = List.empty()
  for p_id in 0..4 {
    let pid = p_id
    (inout producers).push(Thread.start(fn() -> Int {
      let classes: [USize; 8] = [16usize, 32usize, 64usize, 128usize, 256usize, 512usize, 1024usize, 2048usize]
      var sent = 0
      for c in 0usize..8usize {
        let sz = classes[c]
        for k in 0usize..per_prod_per_class {
          let tag = to_u8(((to_usize(pid) * 31usize + c * 17usize + k + 1usize) & 255usize) | 1usize)
          unsafe {
            let p = heap_alloc(sz)
            check_all_zero(p, sz)
            poison_all(p, sz, tag)
            assert ch.send(BlockMsg(ptr: int_from_ptr(p), sz: sz, tag: tag))
          }
          sent += 1
        }
      }
      if remaining.fetch_add(-1) == 1 {
        ch.close()
      }
      sent
    }))
  }

  var consumers: List[Thread] = List.empty()
  for _ in 0..4 {
    (inout consumers).push(Thread.start(fn() -> Int {
      var freed = 0
      loop {
        let msg = ch.recv() else { break }
        unsafe {
          let p = ptr_from_int(msg.ptr)
          assert load_u8(p, 0usize) == msg.tag
          assert load_u8(p, msg.sz - 1usize) == msg.tag
          poison_all(p, msg.sz, 0xFFu8)
          heap_free(p)
        }
        freed += 1
      }
      freed
    }))
  }

  var total_sent = 0
  for t in producers { total_sent += t.join() }
  var total_freed = 0
  for t in consumers { total_freed += t.join() }
  assert total_sent == total_freed
  total_freed
}

test "producer-consumer 4x4 full-byte poison across half-drain (3072 blocks/class)" {
  let base_live = heap_live_count()
  let before_allocs = heap_alloc_count()
  let before_frees = heap_free_count()

  let expected = 4 * 8 * 768
  let moved = run_full_poison(768usize)
  assert moved == expected
  assert heap_live_count() == base_live
  assert heap_alloc_count() == heap_free_count()
  assert heap_alloc_count() - before_allocs >= to_u64(expected)
  assert heap_free_count() - before_frees >= to_u64(expected)
}
'''

DOUBLE_FREE_CASES = {
    "single_thread_slab_double_free": r'''module main
use std.rt (heap_alloc, heap_free)
fn main() {
  unsafe {
    let p = heap_alloc(64usize)
    heap_free(p)
    heap_free(p)
  }
}
''',
    "single_thread_large_double_free": r'''module main
use std.rt (heap_alloc, heap_free)
fn main() {
  unsafe {
    let p = heap_alloc(8192usize)
    heap_free(p)
    heap_free(p)
  }
}
''',
    "multi_thread_tls_double_free": r'''module main
use std.rt (heap_alloc, heap_free)
use std.thread (Thread)
fn main() {
  let t = Thread.start(fn() -> Int {
    unsafe {
      let p = heap_alloc(64usize)
      heap_free(p)
      heap_free(p)
    }
    1
  })
  let _ = t.join()
}
''',
    "multi_thread_fresh_carved_0xdeadf00e_free": r'''module main
use std.rt (heap_alloc, heap_free, int_from_ptr, ptr_from_int, load_u32)
use std.thread (Thread)
fn main() {
  let t = Thread.start(fn() -> Int {
    unsafe {
      // First class-0 (16B, stride 32B) alloc in fresh thread carves a 128-block run.
      // The immediately adjacent carved block at p + 32 carries header magic 0xdeadf00e.
      let p = heap_alloc(16usize)
      let carved_hdr = ptr_from_int(int_from_ptr(p) + 16usize)
      let carved_payload = ptr_from_int(int_from_ptr(p) + 32usize)
      assert load_u32(carved_hdr, 0usize) == 0xdeadf00eu32
      heap_free(carved_payload)
    }
    1
  })
  let _ = t.join()
}
''',
}


def run_cmd(cmd, cwd, env=None, timeout=60):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def check_hello_sizes(compiler: Path, temp: Path):
    x64_out = temp / "hello-x64"
    a64_out = temp / "hello-a64"
    p_x64 = run_cmd([str(compiler), "build", str(ROOT / "examples/hello"),
                     "--release", "--strip", "--no-cache", "-o", str(x64_out)], cwd=ROOT)
    assert p_x64.returncode == 0, (p_x64.returncode, p_x64.stdout, p_x64.stderr)
    x64_size = x64_out.stat().st_size
    assert x64_size == 840, f"examples/hello x86-64 size {x64_size} != 840"

    p_run = run_cmd([str(x64_out)], cwd=temp)
    assert p_run.returncode == 0 and p_run.stdout == "Hello, world!\n", (p_run.returncode, p_run.stdout, p_run.stderr)

    p_a64 = run_cmd([str(compiler), "build", str(ROOT / "examples/hello"),
                     "--release", "--strip", "--no-cache", "--target", "aarch64-linux",
                     "-o", str(a64_out)], cwd=ROOT)
    assert p_a64.returncode == 0, (p_a64.returncode, p_a64.stdout, p_a64.stderr)
    a64_size = a64_out.stat().st_size
    assert a64_size == 792, f"examples/hello AArch64 size {a64_size} != 792"


def first_page(compiler: Path, temp: Path):
    import resource

    src, exe = temp / "first_page.swt", temp / "first_page"
    src.write_text(r'''module first_page
use std.env (arg_count)
use std.rt (heap_alloc, heap_free, int_from_ptr, load_u8, store_u8, heap_live_count)

fn main() io {
  let n = arg_count()
  unsafe {
    // 352 fixed bytes + five 64-byte bins + four slab headers + all
    // four payloads fill one page. Keep every block live across refill.
    let a = heap_alloc(2048usize)
    let b = heap_alloc(1024usize)
    let c = heap_alloc(256usize)
    let d = heap_alloc(32usize)
    let base = int_from_ptr(a)
    assert base % 4096usize == 688usize
    assert int_from_ptr(b) == base + 2064usize
    assert int_from_ptr(c) == base + 3104usize
    assert int_from_ptr(d) == base + 3376usize
    for i in 0usize..2048usize {
      assert load_u8(a, i) == 0u8
      store_u8(a, i, 99u8)
    }
    store_u8(d, 31usize, 77u8)
    if n > 1usize {
      let extra = heap_alloc(16usize)
      assert int_from_ptr(extra) / 4096usize != base / 4096usize
      assert load_u8(extra, 0usize) == 0u8
      heap_free(extra)
    }
    assert load_u8(a, 2047usize) == 99u8 && load_u8(d, 31usize) == 77u8
    heap_free(a)
    let again = heap_alloc(2048usize)
    assert int_from_ptr(again) == base
    for i in 0usize..2048usize { assert load_u8(again, i) == 0u8 }
    heap_free(again)
    heap_free(b)
    heap_free(c)
    heap_free(d)
    assert heap_live_count() == 0
  }
}
''')

    def build(*flags):
        result = run_cmd([compiler, "build", src, "--release", "--strip", *flags, "-o", exe], temp)
        assert result.returncode == 0, result
        valid, error = assert_zero_libc_pie(exe)
        assert valid, error
        loads = [h for h in parse_elf64(exe)[2] if h[0] == PT_LOAD]
        assert [h[1] for h in loads] == [PF_R | PF_X, PF_R, PF_R | PF_W], loads
        assert loads[-1][3] % 4096 == 0 and loads[-1][4] == 0, loads
        return loads[-1][5]

    def limited():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_DATA, (4096, 4096))

    for flags in (("--no-cache",), (), ()):
        assert build(*flags) == 4096
        for args in ([], ["refill"]):
            result = run_cmd([exe, *args], temp)
            assert result.returncode == 0 and not result.stderr, result
    exact = subprocess.run([exe], preexec_fn=limited, capture_output=True, timeout=10)
    assert exact.returncode == 0 and not exact.stderr, exact
    # Where RLIMIT_DATA covers anonymous mmap, requesting another block
    # must take the ordinary checked allocation failure path.
    more = subprocess.run([exe, "refill"], preexec_fn=limited, capture_output=True, timeout=10)
    assert more.returncode == 0 or (more.returncode == 101 and b"panic" in more.stderr), more
    assert build("--no-cache", "--hardened") != 4096
    assert build("--no-cache", "--link-base", "0") == 672


def exercise(compiler: Path, temp: Path):
    first_page(compiler, temp)
    # 1: Pure single-threaded slab and large zeroing
    st_src = temp / "single_thread_zero.swt"
    st_src.write_text(SINGLE_THREAD_PROGRAM)
    for extra in ([], ["--check-leaks"]):
        p = run_cmd([str(compiler), "test", str(st_src), "--json", *extra], cwd=temp)
        assert p.returncode == 0, ("single-thread", extra, p.returncode, p.stdout, p.stderr)
        res = json.loads(p.stdout)
        assert res["ok"] and res["passed"] == 5 and res["failed"] == 0, ("single-thread", extra, res)

    # 2: Multi-threaded fresh-carved (0xdeadf00e) & dirty block zeroing
    mt_src = temp / "multi_thread_fresh.swt"
    mt_src.write_text(MULTI_THREAD_FRESH_PROGRAM)
    for extra in ([], ["--check-leaks"]):
        p = run_cmd([str(compiler), "test", str(mt_src), "--json", *extra], cwd=temp)
        assert p.returncode == 0, ("multi-thread", extra, p.returncode, p.stdout, p.stderr)
        res = json.loads(p.stdout)
        assert res["ok"] and res["passed"] == 8 and res["failed"] == 0, ("multi-thread", extra, res)

    # 3: Double-free traps (dirty 0xdeadf00d + fresh-carved 0xdeadf00e)
    for name, src in DOUBLE_FREE_CASES.items():
        path = temp / f"{name}.swt"
        exe = temp / name
        path.write_text(src)
        pb = run_cmd([str(compiler), "build", str(path), "--no-cache", "-o", str(exe)], cwd=temp)
        assert pb.returncode == 0, (name, pb.returncode, pb.stdout, pb.stderr)
        pr = run_cmd([str(exe)], cwd=temp)
        assert pr.returncode != 0, f"{name} unexpectedly succeeded (rc=0)"

    # 4a: Producer-consumer 4x4 half-drain stress (normal, --check-leaks, --race)
    pc_src = temp / "producer_consumer.swt"
    pc_src.write_text(PRODUCER_CONSUMER_PROGRAM)
    for extra in ([], ["--check-leaks"]):
        p = run_cmd([str(compiler), "test", str(pc_src), "--json", *extra], cwd=temp)
        assert p.returncode == 0, ("pc", extra, p.returncode, p.stdout, p.stderr)
        res = json.loads(p.stdout)
        assert res["ok"] and res["passed"] == 8 and res["failed"] == 0, ("pc", extra, res)

    race_env = dict(os.environ)
    race_env["SWEAT_RACE_MAX_MB"] = "64"
    prace = run_cmd([str(compiler), "test", str(pc_src), "--race", "--json"], cwd=temp, env=race_env, timeout=120)
    assert prace.returncode == 0, ("pc --race", prace.returncode, prace.stdout, prace.stderr)
    rres = json.loads(prace.stdout)
    assert rres["ok"] and rres["passed"] == 8 and rres["failed"] == 0, ("pc --race", rres)

    # 4b: Full-byte poison producer-consumer 4x4 half-drain stress (normal & --check-leaks)
    pc_full_src = temp / "producer_consumer_full.swt"
    pc_full_src.write_text(PRODUCER_CONSUMER_FULL_POISON)
    for extra in ([], ["--check-leaks"]):
        p = run_cmd([str(compiler), "test", str(pc_full_src), "--json", *extra], cwd=temp)
        assert p.returncode == 0, ("pc-full", extra, p.returncode, p.stdout, p.stderr)
        res = json.loads(p.stdout)
        assert res["ok"] and res["passed"] == 1 and res["failed"] == 0, ("pc-full", extra, res)

    # 5: examples/hello stripped binary size invariants
    check_hello_sizes(compiler, temp)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    if platform.machine() != "x86_64" or platform.system() != "Linux":
        print("Skipping x86-64 Linux allocator optimization tests on this host")
        return
    with tempfile.TemporaryDirectory() as temp:
        exercise(args.compiler.resolve(), Path(temp))
    print("Allocator optimization tests passed (slab and mapping zeroing, 0xdeadf00e fresh-carved, "
          "double-free guards, 4x4 half-drain stress [normal/--check-leaks/--race], hello 840B/792B)")


if __name__ == "__main__":
    main()
