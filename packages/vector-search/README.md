# Cosine search

Find nearby embeddings in memory. Both indexes accept `List[F64]` vectors
and return `List[Hit]` ranked by descending cosine similarity. Equal scores
favor earlier insertions among the rows examined.

| Choose | Representation | Best use |
|---|---|---|
| `CosineIndex` | Normalized F64 rows, exhaustive scan | Exact ranking, small collections and reference results |
| `HnswIndex` | Normalized F32 rows, HNSW with adaptive inverted lists | Repeated queries over large collections when some misses are acceptable |

This package revision uses `std.math.dot_f32` and `std.math.dot_f64`.
Build the compiler from this checkout with `make bootstrap`.

## Exact search

Create a project and replace `retrieval/src/main.swt` with the example below.

```sh
sweat init retrieval
cd retrieval
sweat add vector_search --path ../packages/vector-search
```

```sweat
module retrieval.main

use std.io (println)
use vector_search (CosineIndex)

fn embedding(x: F64, y: F64) -> List[F64] {
  var v: List[F64] = List.empty()
  (inout v).push(x)
  (inout v).push(y)
  v
}

fn main() io {
  var index = CosineIndex.new(2usize) else panic("invalid dimensions")
  let labels = ["east", "north", "west"]
  let _ = index.insert(embedding(1.0, 0.0)) else panic("east")
  let _ = index.insert(embedding(0.0, 1.0)) else panic("north")
  let _ = index.insert(embedding(-1.0, 0.0)) else panic("west")
  let hits = index.search(embedding(3.0, 4.0), 2usize) else panic("query")
  for hit in hits {
    let label = labels[hit.row]
    println("{label} {hit.score}")
  }
}
```

The nearest rows are north (0.8) and east (0.6). Keep labels or document
IDs in insertion order. `insert` returns the zero-based row number.
`len()` counts indexed rows and `dimensions()` returns the vector width.

- Dimensions must be positive. Insertion and search reject vectors of
  the wrong length, all-zero vectors, NaN and infinity. A failed insert
  leaves the index unchanged.
- `search` validates the query even for an empty index or zero `k`.
  It returns up to `min(k, len())` hits in descending score order.
  Scores range from −1 to 1. Floating-point rounding can affect near ties.
- Both indexes are append-only. To persist or update a collection, keep
  the original vectors and rebuild the index in insertion order.

For `n` vectors of width `d`, the exact index stores `8 × n × d` bytes
plus list capacity. Each query scans every row, retaining a bounded heap
with `O(d + min(k, n))` temporary space including results.

## Approximate search with HNSW

The index combines a hierarchical navigable small-world graph with
contiguous lists of nearby rows. A graph vertex represents one row or the
centroid of a list. A query descends from a sparse upper layer, explores
a wider set of vertices at the base and scores the original vectors in the
selected lists. When all vertices fit in the search breadth, the index
scores their representatives directly.

An insertion joins a nearby list when its cosine similarity to the
representative exceeds a dimension-dependent threshold of at least 0.6.
Otherwise it creates a vertex. Each list holds up to 1,024 rows and up
to 256 KiB of F32 values. Its centroid updates when the list size doubles.
Concentrated data can therefore need far fewer vertices than rows.
Dispersed data tends to keep one vertex per row.

```sweat
module retrieval.main

use std.io (println)
use std.rt (to_f64)
use vector_search (HnswIndex, HnswScratch)

fn embedding(i: USize) -> List[F64] {
  var v: List[F64] = List.empty()
  (inout v).push(to_f64(i))
  (inout v).push(1.0)
  v
}

fn main() io {
  let seed = 42u64
  var graph = HnswIndex.new(2usize, 8usize, 48usize, seed) else panic("configuration")
  for i in 0usize..256usize {
    let _ = graph.insert(embedding(i)) else panic("insert")
  }
  var scratch = HnswScratch.new()
  for i in 1usize..4usize {
    let hits = graph.search_with(embedding(i), 3usize, 32usize, inout scratch) else panic("query")
    let first = hits[0usize]
    println("query={i} nearest={first.row} score={first.score}")
  }
}
```

- `HnswIndex.new(dimensions, m, ef_construction, seed)` accepts `m` from
  2 to 64. Each vertex has room for `2 × m` neighbors at the base and `m`
  per upper level. A higher `m` trades memory and build time for more routes.
  Start with `m = 16` and construction breadth `ef_construction = 128`.
  Construction breadth must be at least `m`.
- `graph.search(query, k, ef)` allocates its own scratch space. For repeated
  searches use `search_with` as above, with one scratch buffer per reader.
  `ef` must be at least `k`. Try 32, 64, 128 and 256 against exact results on
  representative queries. Larger values usually improve recall and cost
  more time. Recall@k is the fraction of the exact top k returned.
- The graph can miss neighbors. If there are at least `m` rows per vertex
  on average, search may stop after enough candidates are available and
  the next representative trails the best cosine score by more than 0.25.
  This helps when clusters are well separated. Use `ef >= len()` to score
  every stored F32 row. Rounding can affect near ties against F64 results.
  Fix the seed, insertion order, compiler and target for reproducible runs.
- `storage_bytes()` counts vector data, adjacency slots, degree counters,
  row IDs and offsets. It excludes list headers, spare capacity and scratch
  space. A scratch buffer uses one 64-bit word and at most one 32-bit
  touched index per 64 graph vertices. The search uses a normalized query,
  at most `ef` retained candidate vertices and a frontier capped at `2 × ef`
  entries. The index supports up to 4,294,967,295 rows, subject to available
  memory.

## Verify and measure

Run these commands from a Linux source checkout.

```sh
./build/sweat-stage2 test packages/vector-search --release
./build/sweat-stage2 bench packages/vector-search --release --json
```

The exact microbenchmark generates and indexes 1,024 deterministic
64-component vectors and runs 16 top-10 searches per operation.
It includes data generation, insertion, search and cleanup.

For a single-worker comparison with independent queries, run the following
from the checkout. The harness reports build time, throughput, recall
against the F64 index, logical index bytes and process peak RSS including
decoded input. Pass `--centers 0` to try isotropic vectors instead of the
default 16 clusters.

```sh
python3 tests/bench_vector_search.py --rows 100000 --dimensions 64 \
  --query-count 256 --runs 3 --ef 32 64 128 256
```
