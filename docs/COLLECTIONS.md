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
`next()` or iterating with `for row in lines(input)` returns owned strings.
`next_view()` returns a view of the next field. All three methods advance
the same cursor.

* `lines(text)` accepts LF and CRLF. A final terminator adds no extra row.
  Empty input has no rows. A lone carriage return stays in the data.
* `split(text, separator)` preserves empty fields, including the one after
  a final separator. An empty separator yields the whole input once,
  matching `String.split`.
* `split_ascii_whitespace(text)` skips empty fields and separates words on
  space, horizontal tab, LF, form feed and CR. Vertical tab and NUL stay in
  the data. Like `split` and `lines`, it supports `next_view()`.
* `Builder.new()` starts empty. `reserve(n)` makes room for at least n
  additional bytes. A successful `try_push_str(text, limit)` leaves the
  total length at or below the byte limit. A failed append changes nothing.
  The limit applies to the logical length. Growth can reserve extra memory.
* `as_string()` copies the written prefix. `clear()` keeps the allocation
  and does not erase old bytes. If builders share storage, the first write
  can allocate a private copy.

## Keep a field without copying it

`text.view(start, end)` returns a `std.core.StringView`. Use it to pass a
field to another function or keep it after a cursor advances. The view
retains the source string, so even a temporary input stays alive.

```sweat
@forbid(unsafe)
module amounts

use std.core (StringView)
use std.strings (lines)

fn amount(ref row: StringView) -> Int {
  let (name, value) = row.split_once("=") else panic("missing separator")
  if name.is_empty() { panic("empty name") }
  value.parse_int() else panic("invalid amount")
}

fn main() {
  var rows = lines("tax=12\r\ncredit=-4\n")
  var total = 0
  loop {
    let row = rows.next_view() else { break }
    total += amount(row)
  }
  assert total == 8
}
```

* `view` and `subslice(start, end)` clamp both byte offsets to the input
  length and exclude the end. Reversed ranges are empty. A boundary can
  fall inside a UTF-8 character.
* `len()` counts bytes. `get(i)` returns `Option[U8]` and gives `none` for an
  out-of-range index. All offsets, including results from `index_of(pattern)`,
  `last_index_of(pattern)` and `find_byte(byte, start)`, are relative to the view.
* `split_once(separator)` and `rsplit_once(separator)` exclude the first
  or last separator and return two views. An empty separator matches at
  the beginning for `split_once` and at the end for `rsplit_once`.
* `parse_int()` accepts an optional sign. `parse_u64()` accepts only
  decimal digits. Both reject empty fields, whitespace and overflow.
  If you already have byte offsets, use `text.parse_int_range(start, end)`
  or `text.parse_u64_range(start, end)`. They exclude the end and reject
  reversed or out-of-bounds ranges. None of these operations copies a field.
* `json_quote()` writes the field as a JSON string, including the surrounding
  quotes, in one allocation. It reads only the view's bytes. A UTF-8
  sequence cut by either boundary gets the same replacement characters as
  `view.to_string().json_quote()`.
* Even a small view keeps the entire input alive. Use `to_string()` to copy
  a field before storing it long-term, then drop the view. `String.slice`
  and `String.as_bytes` still make independent copies.

Run `python3 tests/test_string_view.py --bench` after bootstrapping to compare
time and heap allocations for 50,000 rows on x86-64 and Wasm. The benchmark
alternates `next()` and `next_view()` on both line and whitespace cursors,
checks all totals and reports medians over nine runs after a warmup.

## Find, split and replace

All search positions are zero-based byte offsets. Methods on `String` and
`Bytes` operate on the original data and accept embedded zero bytes.

| Call | Result |
|---|---|
| `index_of(pattern)` | First match as `Option[USize]` |
| `last_index_of(pattern)` | Last match, including overlapping matches |
| `index_of_from(pattern, start)` | First match at or after start, in original coordinates |
| `find_byte(byte, start)` | First matching byte at or after start |
| `count_byte(byte)` | Total matching bytes |

A start past the end returns `Option.none`. An empty pattern at a valid
start matches there. On both strings and byte arrays, `last_index_of`
returns the length for an empty pattern. For example,
`"ababa".last_index_of("aba")` returns `Option.some(2usize)`.

On `Bytes`, `sum_range(start, len)` adds the unsigned byte values into a
`U64` without copying. Like `count_byte_range(byte, start, len)`, it stops
at the end of the buffer and returns zero for an empty range or a start
at or beyond the end. For example, `b"ABC".sum_range(1usize, 8usize)`
returns `133u64`.

`split_once` and `rsplit_once` return an optional pair of strings without
the separator. `strip_suffix` returns the prefix only if the suffix matches.
`count_matches` and `replace` consume non-overlapping matches from the left.
An empty replacement pattern matches at the beginning and after each
decoded character. Invalid UTF-8 consumes one byte at a time. For example,
`"é".replace("", "-")` yields `"-é-"`.

Search uses a byte scan for single-byte needles. Longer patterns filter
candidates using two positions and switch to the Two-Way algorithm after
four failed verifications. On long inputs, one more scan checks the two
suffix starts computed by Two-Way when those positions differ. This helps
when the pattern's endpoints are common but its interior is distinctive.
Worst-case work stays linear in input and pattern length with constant
auxiliary space. Replacement counts matches first so it can allocate the
final string once.

## Check and reuse reserved storage

For `List[T]` and `Bytes`, `capacity()` returns the number of element slots
in the current allocation. Only the first `len()` elements are readable.
Both queries also work as properties. They never allocate or detach a copy.

```sweat
fn main() {
  var bytes = Bytes.with_capacity(64usize)
  bytes.extend("row")
  assert bytes.len == 3usize && bytes.capacity >= 64usize
  let room = bytes.capacity() - bytes.len()
  bytes.reserve(room + 1usize)
  assert bytes.capacity() >= 65usize
}
```

`reserve(n)` makes room for at least `n` additional elements. The growth
factor can vary. A write to shared storage can allocate even when there
is spare capacity. `std.strings.Builder` uses the same byte buffer and
reports capacity in bytes.

## Shorten a list or byte buffer

Use `truncate(limit)` on a mutable `List[T]` or `Bytes` to keep at most
the first `limit` elements. It returns `Unit`. A limit at least as large as
the current length leaves the collection unchanged.

```sweat
fn main() {
  var scores = List.from([17, 11, 8, 5])
  let snapshot = scores
  scores.truncate(2usize)
  scores.push(10)
  assert scores[2usize] == 10 && snapshot[2usize] == 8
}
```

For elements without cleanup, truncation changes only the length. A
later write still respects copy-on-write. Managed values are released
from the end, just as with repeated `pop()`. Truncating a byte buffer
does not erase the bytes held in its storage.

## Combine list operations

Use `xs.filter(fn(x) { x > 0 }).len()` to count positive values. For scalar
lists, optimized x86-64, AArch64 and Wasm builds can count matches directly and
skip allocating a temporary list. The same applies to `.len` and
`.is_empty()` immediately after `filter` or `map`.

The predicate still runs once per element in order, even when the first
element matches. Use `xs.any(fn(x) { x > 0 })` when you want to stop at
the first match.

```sweat
@forbid(unsafe)
module statistics

fn main() {
  let xs = List.from([0, 2, 7, 8, 7])
  let total = xs.filter(fn(x) { x > 2 }).map(fn(x) { x & 3 }).fold(0, fn(sum, x) { sum + x })
  assert total == 6
  assert xs.map(fn(x) { x % 2 }).find(fn(x) { x == 1 }).unwrap_or(0) == 1
}
```

Simple scalar `map` and `filter` chains can share one traversal with
`fold`, `find`, `any`, `all` or a count. The compiler keeps intermediate
lists when it cannot preserve evaluation order, including closures with
captures and operations that might skip or reorder a panic. Use
`python3 tests/test_list_pipeline.py --baseline-compiler /path/to/old/sweat`
to compare allocation counts, output, executable size and running time.

## Read overlapping windows or adjacent batches

`windows(xs, width)` and `chunks(xs, width)` yield `Slice[T]` views of a
list snapshot. They visit the input lazily and share its storage. You can
keep an individual view after the cursor goes away. A later write to the
source list preserves the snapshot and may allocate a private copy.

Here are the half-open ranges for a five-element list.

| Iterator | Ranges |
| --- | --- |
| `windows(xs, 3usize)` | `0..3`, `1..4`, `2..5` |
| `chunks(xs, 3usize)` | `0..3`, `3..5` |

Use `Windows.new(view, width, step, partial)` to choose a stride or work
on a subrange. A step larger than the width leaves gaps. With `partial`
set to `true`, each start inside the view yields a window, even when only
a short tail remains. With `false`, only full windows qualify. Empty input
yields nothing. A zero width or step panics even on empty input.

```sweat
@forbid(unsafe)
module batches

use std.collections (Windows, windows)
use std.core (Slice)

fn main() {
  var xs = List.from([4, 9, 3, 7, 8])
  var rises = 0
  for pair in windows(xs, 2usize) {
    if pair.get(1usize).unwrap_or(0) > pair.get(0usize).unwrap_or(0) {
      rises += 1
    }
  }
  assert rises == 3

  let view: Slice[Int] = Slice.from_list(xs, 1usize, 5usize)
  var cursor: Windows[Int] = Windows.new(view, 3usize, 2usize, true)
  let (lo, hi) = cursor.next_range() else panic("missing first window")
  assert lo == 0usize && hi == 3usize
  xs[3usize] = 99
  let tail = cursor.next() else panic("missing tail")
  assert tail.len() == 2usize && tail.get(0usize).unwrap_or(0) == 7
}
```

`next_range()` and `next()` advance the same cursor. Range indices
are zero-based within the input view and the end index is exclusive. A
plain `for part in cursor` iterates a copy. Use `for part in inout cursor`
to resume with the next window after a `break`.

## Compute offsets in one pass

`scan(values, seed, step)` returns the seed and each successive result of
`step(accumulator, item)`, from left to right. It reserves the output list
once. Empty input produces a list containing only the seed. Use `fold`
when only the final value matters.

```sweat
@forbid(unsafe)
module offsets

use std.collections (scan)

fn main() {
  let fields = List.from(["é", "cat", ""])
  let bytes = scan(fields, 0usize, fn(pos: USize, field: String) -> USize {
    pos + field.len()
  })
  // Field i spans bytes[i]..bytes[i + 1] in the concatenated text.
  assert bytes[0usize] == 0usize && bytes[1usize] == 2usize
  assert bytes[2usize] == 5usize && bytes[3usize] == 5usize
}
```

## Write decimal numbers to a stream

```sweat
@forbid(unsafe)
module report
use std.io (BufWriter)

fn report() io fails IoError {
  var out = BufWriter.new(1)
  out.write_int(-7)?
  out.write(",")?
  out.write_u64_line(42u64)?
  out.flush()?
}

fn main() io {
  match report() { .ok(_) {} .err(e) { panic(e.message) } }
}
```

`write_int` and `write_u64` format directly into the buffered output
without constructing a temporary string. The `_line` variants append LF.
Flush once at the end of a batch to report any pending write errors.

## Store a bounded stack inline

In 1.1.7, use `FixedStack[[T; N]]` for last-in, first-out work with a known
capacity. The stack holds `N` option slots and a length. Its storage never
grows or allocates a heap buffer. A value you put in it may allocate on its
own. Account for the full array, including tags and padding, when sizing a
thread stack.

```sweat
module pending
@forbid(unsafe)
use std.collections (FixedStack)

fn main() {
  var tasks: FixedStack[[Int; 2]] = FixedStack.new()
  assert tasks.try_push(10) && tasks.try_push(20)
  let retry = tasks.push_or_return(30) else { panic("expected a full stack") }
  assert retry == 30 && tasks.is_full()
  assert tasks.pop() == Option.some(20)
  assert tasks.try_push(retry)
  assert tasks.peek() == Option.some(30)
  tasks.clear()
  assert tasks.is_empty() && tasks.remaining() == 2usize
}
```

`try_push` drops the incoming value on failure. `push_or_return` instead
returns it in `some` and returns `none` on success. `pop` transfers ownership;
`peek` reads by value, so move-only items require `pop`. `clear` drops live
items in reverse push order. At capacity zero the stack is both empty and
full. Types with effectful destructors require corresponding cleanup effects;
the current methods support pure cleanup.

## Store a bounded deque inline

In 1.1.7, use `FixedDeque[[T; N]]` for double-ended work with a known
capacity. It follows the [fixed-capacity rules](#store-a-bounded-stack-inline)
above and mirrors the growable `Deque` API below: `N` option slots plus a
head index and a length, wrapping in either direction. Storage never grows
and allocates nothing; a value stored in it may allocate on its own. Account
for the full array, including tags and padding, when sizing a thread stack.

```sweat
module staging
@forbid(unsafe)
use std.collections (FixedDeque)

fn main() {
  var q: FixedDeque[[Int; 3]] = FixedDeque.new()
  assert q.try_push_back(10) && q.try_push_front(5)
  assert q.push_back_or_return(20).is_none() && q.is_full()
  assert q.front() == Option.some(5) && q.back() == Option.some(20)
  assert q.push_back_or_return(30) == Option.some(30)
  assert q.pop_front() == Option.some(5) && q.try_push_back(30)
  assert q.back() == Option.some(30) && q.get(1usize) == Option.some(20)
  q.clear()
  assert q.is_empty() && q.remaining() == 3usize
}
```

Single pushes come in the same two forms as the stack: `try_push_back` and
`try_push_front` drop the incoming value on failure, while
`push_back_or_return` and `push_front_or_return` return the original value
in `some` and return `none` on success. `pop_front` and `pop_back` transfer
ownership; `front`, `back` and `get` read by value, so move-only items
require a pop. `clear` drops live items back-to-front, exactly once each,
and keeps the capacity, head reset to the first slot. At capacity zero the
deque is both empty and full, every push is refused, and every pop and read
returns `none`. Like `FixedStack`, types with effectful destructors require
corresponding cleanup effects; the current methods support pure cleanup.

Batch appends keep whole-batch refusal separate from partial append:

| Call | Rule | Result |
|---|---|---|
| `push_back_all(values)` / `push_front_all(values)` | Whole batch, by move. All of `values` must fit. | The emptied source list on success; the original list, unchanged and undropped, on refusal. |
| `push_back_upto(ref values)` / `push_front_upto(ref values)` | Partial, by copy. Copies as many leading items as fit. | How many items were copied; the source list is left unchanged. |
| `can_accept(count)` | Ask first. | Whether a batch of `count` items would fit whole. |

For a front batch, `values[0]` becomes the new front in both forms. The
partial forms read elements by value, so move-only items cannot use them:
move a whole batch with `push_back_all` or `push_front_all`, or loop over
single `push_*_or_return` calls for a partial move. A refused whole batch
moves nothing and drops nothing, so the returned list still owns every
rejected resource. Use a channel for communication between threads.

## Store a bounded indexed list inline

In 1.1.7, use `FixedList[[T; N]]` when code addresses elements by index or
inserts and removes in the middle: focus paths, small command batches and
layout children. Live elements occupy contiguous slots `[0, len)` in order,
so an index keeps naming the same element until an insertion or removal
shifts the tail. Storage never grows and allocates nothing; a value stored
in it may allocate on its own.

```sweat
module focus
@forbid(unsafe)
use std.collections (FixedList)

fn main() {
  var path: FixedList[[Int; 4]] = FixedList.new()
  assert path.try_push(10) && path.try_insert_at(0usize, 5)
  assert path.insert_at_or_return(1usize, 7).is_none()
  assert path.get(1usize) == Option.some(7) && path.back() == Option.some(10)
  assert path.remove_at(0usize) == Option.some(5)
  assert path.front() == Option.some(7)
  assert path.replace_at(1usize, 9) == Option.some(10)
  assert path.pop_back() == Option.some(9)
  path.clear()
  assert path.is_empty() && path.remaining() == 4usize
}
```

`push_or_return` and `try_push` append at the back, as on `FixedStack`.
`insert_at_or_return(index, value)` shifts the tail one slot toward the back
and returns `none`, or returns the original value unchanged when the list
is full or `index` is past the back; `index == len` appends.
`try_insert_at` is the dropping form. `remove_at(index)` transfers the
element to the caller and shifts the tail toward the front, returning
`none` at or past the back. `replace_at` swaps an element and returns the
previous one. All shifts move elements with `std.mem.replace`, never copy
them, so move-only items work with every mutating method; `get`, `front`,
`back` and `to_list` read by value and reject move-only items at compile
time. `clear` drops live items back-to-front, exactly once each, and keeps
the capacity. At capacity zero the list is both empty and full and every
insertion is refused with its value returned.

Choosing between the bounded containers and the growable deque:

| Container | Addressing | Ends | Indexed insert/remove | Growth |
|---|---|---|---|---|
| `FixedList[[T; N]]` | Contiguous `[0, len)` | Back is O(1); front removal shifts | O(n) move shift, order preserved | Refuses whole, returns the value |
| `FixedDeque[[T; N]]` | Ring buffer, logical index | Both ends O(1) | Not offered; rebuild via `to_list`/`push_back_all` | Refuses whole, returns the value |
| `Deque[T]` | Ring buffer, logical index | Both ends amortized O(1) | Not offered | Grows, may allocate and copy |

Use `FixedDeque` for queues and double-ended staging, `FixedList` when
indices are the API, and `Deque` when the bound is not known up front.

## Track enum variants in a set

`EnumSet[E, [U64; W]]` stores which variants of an enum are present, one
bit per variant, for modifier keys, capability checks and invalidation
flags. Reflection supplies the variant count, but not variant values, so
each enum supplies its dense ordinal with one small match through the
`EnumOrdinal` trait; sparse wire tags stay outside the set and convert to
ordinals in caller code, so two distinct tags can never collapse onto one
bit.

```sweat
module keys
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
  var held: EnumSet[Mod, [U64; 1]] = EnumSet.new()
  assert held.variant_count() == 3usize
  assert held.insert(Mod.ctrl) && held.insert(Mod.shift)
  assert held.contains(Mod.ctrl) && !held.contains(Mod.alt)
  assert held.toggle(Mod.alt) && held.len() == 3usize
  let words = held.to_words()
  assert words[0usize] == 7u64
  match EnumSet[Mod, [U64; 1]].from_words(List.from([8u64])) {
    .none {}
    .some(_) { panic("unknown bit accepted") }
  }
}
```

Every value method takes this `E`, so inserting a value from another enum
is a type error. `new()` panics when the word array cannot hold every
variant. Ordinals at or past `variant_count()` are refused by
`insert_ord`/`remove_ord` and read as absent by `contains_ord`;
`insert`/`contains`/`remove` refuse likewise when an `ordinal` impl
returns an out-of-range value. `union`, `intersect` and `difference`
return fresh sets; `clear` empties in place. `for_each_ord` visits set
ordinals in ascending order across word boundaries. `to_words` snapshots
the words for a wire boundary and `from_words` reloads them, returning
`none` unchanged when the length differs from the word count or any bit
at or past the variant count is set. The container allocates nothing.

## Choose a queue

```sweat
@forbid(unsafe)
module queues

use std.collections (BinaryHeap, Deque, equal_range, binary_search)

fn main() {
  var pending: Deque[Int] = Deque.with_capacity(3usize)
  pending.push_back(4)
  pending.push_front(2)
  pending.push_back(4)
  let ordered = pending.to_list()
  let (first, end) = equal_range(ordered, 4)
  assert first == 1usize && end == 3usize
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
  return the length. `equal_range` returns both bounds as a half-open
  interval. For a missing key both indices are the insertion position.
  `binary_search` returns the first equal index or
  `Option.none`. `partition_point` finds the end of a prefix satisfying
  a predicate. These take logarithmic time. `is_sorted` and
  `reverse(inout values)` take linear time.

## Insert keys and retrieve previous values

When you know how many distinct keys to expect, use
`Map.with_capacity(n)` or `Set.with_capacity(n)`. A fresh collection
can accept that many distinct entries without growing its storage.
Zero reserves no storage. Copies, deletions and the keys or values
themselves can still require allocations. For counts from a file or
network input, check the size against your application's limits first.

Use `get_or_insert` to give each distinct key its first position. It
evaluates the default argument on every call, even for existing keys.
Use `insert` to replace a value and retrieve the previous one. Both share
the normal insertion path and avoid a second lookup on a missing key.

```sweat
@forbid(unsafe)
module positions

fn main() {
  var first: Map[String, Int] = Map.with_capacity(2usize)
  assert first.get_or_insert("blue", 3) == 3
  assert first.get_or_insert("blue", 7) == 3
  let snapshot = first
  assert first.insert("blue", 9).unwrap_or(-1) == 3
  assert first.insert("green", 2).is_none()
  assert snapshot.get("blue").unwrap_or(-1) == 3
  assert first.get("blue").unwrap_or(-1) == 9
}
```

Replacing an entry preserves its position. Reinserting a removed key puts it
last. Values follow the normal copy-on-write rules. Use `set` when you do
not need the old value, or `set_io` if cleanup needs I/O.

## Combine sets

Import `Set` and `Map` from `std.core`. Both support `clear()`.
`Set.insert` returns true only for a new value. `union`, `intersection`,
`difference` and `symmetric_difference` return independent results.
The surviving left-hand elements retain insertion order, followed by any
right-only elements in insertion order. Use `is_subset` or `is_disjoint`
when only the relationship matters.

To accumulate batches into a mutable set, call `result.union_with(batch)`.
It reuses reserved capacity and appends missing keys in batch order.
The source set and any earlier copies of `result` remain unchanged.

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
