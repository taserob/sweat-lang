# Collections and text processing

Use `std.collections` for queues, heaps and ordered lists. Use `std.strings`
to build output or iterate over records. Both are built into the compiler.
The [generated reference](agent/llms-full.txt) lists their signatures.

## Parse a column without allocating a string per row

```sweat
@forbid(unsafe)
module totals

use std.io (println)
use std.strings (Builder, lines)

fn main() io {
  let input = "10\r\n-2\n7"
  var rows = lines(input)
  var sum = 0
  loop {
    let (start, end) = rows.next_range() else { break }
    let amount = input.parse_int_range(start, end) else panic("invalid integer")
    sum += amount
  }
  var message = Builder.with_capacity(32usize)
  message.push_str("Total ")
  assert message.try_push_str(String.from_int(sum), 32usize)
  println(message.as_string())
}
```

The output is `Total 15`. The cursor owns a shared copy of its input. Each
range uses byte offsets in the original string and excludes its end. Calling
`next()` or iterating with `for row in lines(input)` returns owned strings
instead. Both styles advance the same cursor.

* `lines(text)` accepts LF and CRLF. A final terminator adds no extra row.
  Empty input has no rows. A lone carriage return stays in the data.
* `split(text, separator)` preserves empty fields, including the one after
  a final separator. An empty separator yields the whole input once,
  matching `String.split`.
* `Builder.new()` starts empty. `reserve(n)` makes room for at least n
  additional bytes. A successful `try_push_str(text, limit)` leaves the
  total length at or below the byte limit. A failed append changes nothing.
  The limit applies to the logical length. Growth can reserve extra memory.
* `as_string()` copies the written prefix. `clear()` keeps the allocation
  and does not erase old bytes. If builders share storage, the first write
  can allocate a private copy.

## Find, split and replace

All search positions are zero-based byte offsets. Methods on `String` and
`Bytes` operate on the original data and accept embedded zero bytes.

| Call | Result |
|---|---|
| `index_of(pattern)` | First match as `Option[USize]` |
| `index_of_from(pattern, start)` | First match at or after start, in original coordinates |
| `find_byte(byte, start)` | First matching byte at or after start |
| `count_byte(byte)` | Total matching bytes |

A start past the end returns `Option.none`. An empty pattern at a valid
start matches there. On strings, `last_index_of` includes overlapping
matches and returns the length for an empty pattern. For example,
`"ababa".last_index_of("aba")` returns `Option.some(2usize)`.

`split_once` and `rsplit_once` return an optional pair of strings without
the separator. `strip_suffix` returns the prefix only if the suffix matches.
`count_matches` and `replace` consume non-overlapping matches from the left.
An empty replacement pattern matches at the beginning and after each
decoded character. Invalid UTF-8 consumes one byte at a time. For example,
`"é".replace("", "-")` yields `"-é-"`.

Search uses a byte scan for single-byte needles. Longer patterns filter
candidates using two positions and switch to the Two-Way algorithm after
four failed verifications. This bounds the worst-case work linearly in
input and pattern length with constant auxiliary space. Replacement counts
matches first so it can allocate the final string once.

## Choose a queue

```sweat
@forbid(unsafe)
module queues

use std.collections (BinaryHeap, Deque, lower_bound, upper_bound, binary_search)

fn main() {
  var pending: Deque[Int] = Deque.with_capacity(3usize)
  pending.push_back(4)
  pending.push_front(2)
  pending.push_back(4)
  let ordered = pending.to_list()
  assert lower_bound(ordered, 4) == 1usize
  assert upper_bound(ordered, 4) == 3usize
  assert binary_search(ordered, 7).is_none()

  var jobs: BinaryHeap[Int] = BinaryHeap.from_list(ordered, false)
  assert jobs.pop().unwrap_or(-1) == 4
  assert pending.pop_front().unwrap_or(-1) == 2
  assert ordered[0usize] == 2
}
```

* A `Deque` uses a circular buffer. Push and pop at either end take
  amortized constant time with unique storage. `front`, `back`, `get`
  and both pop operations return options. `clear` releases held elements
  and keeps the capacity. Use `reserve` to prepare for a batch.
* `BinaryHeap.empty()` gives the largest item first. `BinaryHeap.min_heap()`
  gives the smallest first. `from_list(values, minimum)` builds a heap in
  linear time. `peek` takes constant time and `push` and `pop` take
  logarithmic time, excluding growth or copy-on-write. Equal priorities
  have no guaranteed order. Use a total ordering.
* Copying a queue or heap shares its storage. A later mutation may copy
  it. For communication between threads use a channel or a
  [bounded pipeline](../packages/pipeline/README.md).
* On ascending lists, `lower_bound` finds the first element at least as
  large as the key and `upper_bound` the first larger element. Either may
  return the length. `binary_search` returns the first equal index or
  `Option.none`. `partition_point` finds the end of a prefix satisfying
  a predicate. These take logarithmic time. `is_sorted` and
  `reverse(inout values)` take linear time.

## Combine sets

Import `Set` and `Map` from `std.core`. Both support `clear()`.
`Set.insert` returns true only for a new value. `union`, `intersection`,
`difference` and `symmetric_difference` return independent results.
The surviving left-hand elements retain insertion order, followed by any
right-only elements in insertion order. Use `is_subset` or `is_disjoint`
when only the relationship matters.

## Measure on your machine

Run from the repository root with Go and Rust installed. Omit the compiler
options for comparisons you do not need. Use a Sweat compiler built from
commit `4ca3783` for the original baseline.

```sh
make analytics
python3 tests/bench_native_search.py --baseline-compiler /path/to/old/sweat \
    --go go --rustc rustc --runs 9 --output build/native-search.json
build/analytics build/native-search.json > build/native-search.html
```

The runner checks every result against an independent reference. It
alternates program order, excludes file reads and records individual
nanosecond samples after a warmup. The chart displays milliseconds.
The byte and four-byte cases each scan roughly 1 MiB 32 times. The two
repetitive inputs test absent patterns, including one with common bytes at
both endpoints. The log case looks for the final error after 22,000
informational records eight times. Only the two Sweat builds run the
200,000-insertion set workload with 50,000 distinct integers.

## Sort a list

```sweat
@forbid(unsafe)
module sorting

use std.collections (sort_unstable, sort_ints, is_sorted)

fn main() {
  var names: List[String] = List.empty()
  names.push("zebra")
  names.push("apple")
  names.push("plum")
  sort_unstable(inout names)
  assert names[0usize] == "apple"
  var samples: List[Int] = List.empty()
  for x in [40, -12, 8, -12] { samples.push(x) }
  let original = samples
  sort_ints(inout samples)
  assert is_sorted(samples)
  assert original[0usize] == 40
}
```

* Use `values.sort()` for a stable sorted copy. Use `sort_by` for a custom comparison.
* `sort_unstable(inout values)` orders a list with a total ordering in place.
  It partitions around the median of three samples, groups equal keys,
  and switches to insertion sort for at most 16 elements. A depth limit
  of twice the floor of log₂(n) triggers a heapsort fallback. Recursion
  follows the smaller side, using O(log n) stack space and O(n log n)
  comparisons in the worst case. Equal keys may change order.
* `sort_ints(inout values)` trades temporary storage for throughput on
  signed integers. For 256 or more elements it skips redundant sign
  bytes and runs up to eight byte passes. Keys in the range −128 to 127
  use direct counting. Other mixed inputs use an eight-byte scratch slot
  per element. Smaller lists use the generic in-place sort. On x86-64
  with AVX2, vector instructions detect and reverse descending runs.
* Both functions recognize already sorted and reverse-sorted input in
  linear time. A write to shared storage can allocate a private copy.
  Use the generic version when scratch space is limited.

### Local sorting measurements

The [sort benchmark](../tests/bench_sort.py) times only sorting, including
any internal allocations, on 200,000 signed 64-bit values. It checks the
same order-sensitive checksum across implementations. Each column shows
the median in milliseconds over 21 runs after warmup on CPU 7 of a Ryzen 9 8945HX
running Linux x86-64. The order rotated between runs.
The random values span a signed 31-bit range, so the integer path takes
four passes. Full-width values can take eight.

| Operation | Random | Seven keys | Sorted | Reversed |
|---|---:|---:|---:|---:|
| Sweat sort_unstable | 20.523 | 2.754 | 0.285 | 0.481 |
| Sweat sort_ints | 1.595 | 0.265 | 0.021 | 0.044 |
| Sweat stable copy | 31.216 | 21.607 | 13.546 | 17.528 |
| [Go 1.27.1 slices.Sort](https://pkg.go.dev/slices#Sort) | 9.468 | 1.414 | 0.084 | 0.126 |
| [Rust 1.100.1 sort_unstable](https://doc.rust-lang.org/std/primitive.slice.html#method.sort_unstable) | 1.863 | 0.340 | 0.079 | 0.062 |
| Rust sort_unstable, native CPU | 1.862 | 0.342 | 0.040 | 0.097 |

The specialized integer sort won on these inputs. Rust’s general-purpose
comparison sort beat Sweat’s generic comparison sort. Both Rust builds
use `-O`, and the native build adds `-C target-cpu=native`.

Run `taskset -c 7 python3 tests/bench_sort.py --runs 21` after `make bootstrap` with
Go and Rust on PATH. The stable copy has a different memory and ordering
contract. Its timing gives the cost of the earlier Sweat API.

## Select a median or percentile

Use a zero-based rank. Both functions return `Option.none` for an empty
list or an out-of-range rank and leave the input unchanged in those cases.

```sweat
@forbid(unsafe)
module median
use std.collections (nth_int, select_nth_unstable)

fn main() {
  var samples: List[Int] = List.empty()
  samples.push(40)
  samples.push(10)
  samples.push(20)
  let median = nth_int(samples, 1usize) else panic("empty sample")
  assert median == 20 && samples[0usize] == 40
  let pivot = select_nth_unstable(inout samples, 1usize) else panic("empty sample")
  assert pivot == median && samples[1usize] == median
}
```

* `nth_int` borrows the list. It recognizes ascending and descending input,
  then uses byte histograms for mixed input. It checks the guessed signed
  width on the first pass. At most eight digits and one corrective pass
  are needed. A final scan can finish a small bucket by insertion into
  a 128-element array. The histogram and candidate arrays use 3 KiB of
  stack storage in total. Work is linear in list length, with no heap
  allocation even when another caller shares the list.
* `select_nth_unstable` works on any ordered element type. It places the
  selected value at its rank. Earlier elements compare less than or equal
  to it and later elements compare greater than or equal. The partitions
  can be unordered. Like other list mutations it may copy shared storage.
  It follows one partition at a time and falls back to heapsort when the
  depth budget expires, bounding worst-case work by O(n log n).

### Read-only p95 on Linux x86-64

Run `taskset -c 7 python3 tests/bench_rank.py --compiler build/sweat --runs 15`
on a machine with CPU 7 available. The table shows medians on a Ryzen 9
8945HX after one warmup, rotating execution order. Each query preserves
1,048,576 signed integers and reads rank 996,147. The harness checks the
answer and compares hashes of the inputs after selection.

| Implementation | 31-bit random (ms) | 64 keys (ms) | Sorted (ms) | Full width (ms) | Peak KiB | Stripped bytes |
|---|---:|---:|---:|---:|---:|---:|
| Sweat release | 2.540 | 1.126 | 0.252 | 3.473 | 16,420 | 15,464 |
| Rust 1.100.1 -O | 4.166 | 4.327 | 3.898 | 4.239 | 18,744 | 353,424 |
| Rust -O native | 4.309 | 4.320 | 3.900 | 4.213 | 18,724 | 354,832 |
| Rust -O native with reusable buffer | 1.932 | 1.788 | 1.393 | 1.606 | 18,764 | 355,240 |

Rust's [slice selection](https://doc.rust-lang.org/std/primitive.slice.html#method.select_nth_unstable)
mutates its input. The first two Rust variants time cloning and selection.
The last copies into an already initialized 8 MiB buffer and wins on both
wide random inputs. Sweat wins on sorted and low-cardinality data even
against that variant. Input generation, hashing and destruction are outside
the timer. Peak memory is Linux VmHWM for the whole process across all
four inputs, including list construction. These measurements apply to
read-only queries. Callers free to reorder their input can skip the copy.
