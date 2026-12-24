# ecs

Deterministic, zero-libc sparse-set Entity Component System (ECS) built on Sweat's
Phase 1 pack types (`Query[...Ts: Component]` with `(Column[Ts]...)` template-element
splices). All user-facing modules (`ecs`, `ecs.query`, `ecs.commands`) enforce
`@forbid(unsafe)`; type-erased column storage is isolated to a single audited kernel
module (`ecs.world`).

Add a local dependency using `sweat add ecs --path /path/to/sweat/packages/ecs`.

## Storage Model

Entities are generational 64-bit handles (`ecs.Entity`):

```text
[63:56] world_tag   (U8,  1..=255; 0 reserved for NIL)
[55:24] generation  (U32, starts at 1, permanently retires at U32.max — never wraps)
[23:0]  slot        (U24, 0..16,777,215)
```

- `EntityAllocator` manages slots with an intrusive free list and an optional hard
  capacity cap (`EntityAllocator.with_cap` / `World.with_cap`).
- Foreign-world handles (mismatched `world_tag`) and stale handles (mismatched
  `generation` or retired slot) are rejected everywhere (`alive`, `despawn`,
  `insert`, `remove`, `get`).
- Note: `spawn` is a reserved Sweat concurrency keyword, so entity creation uses
  `spawn_entity()`.

Each component type `T: Component` is stored in a single-owner sparse-set
`Column[T]` (`pub resource struct Column[T]`):

- `dense: List[T]` — contiguous component payload storage for cache-friendly scans.
- `dense_ent: List[U32]` — parallel entity slot index for each dense element.
- `sparse: List[U32]` — slot-indexed table holding the dense index or
  `EMPTY_SENTINEL` (`0xFFFF_FFFFu32`).
- `added_tick: List[U32]` — world tick when each component was inserted or replaced.
- Removal is O(1) swap-remove via `std.mem.replace` + `List.pop` with zero heap
  allocations and zero element copies.
- Making `Column[T]` a single-owner `resource struct` prevents Copy-on-Write
  refcount bumps and accidental backing-array clones during in-place mutation.

## Safe vs Audited Kernel Boundary

| Module | Safety policy | Responsibility |
|---|---|---|
| `src/lib.swt` (`ecs`) | `@forbid(unsafe)` | `Entity`, `NIL`, `ComponentId`, `Component`, `EntityAllocator`, `Column[T]` |
| `src/query.swt` (`ecs.query`) | `@forbid(unsafe)` | Pack `Query[...Ts: Component]`, `With`/`Without`, `Query1Cb`..`Query4Cb`, `QueryCb[Q]`, smallest-column drivers |
| `src/commands.swt` (`ecs.commands`) | `@forbid(unsafe)` | FIFO `CmdBuf[T]`, `Commands`, overwrite-oldest `EventRing[T]`, `Schedule` write-set checker |
| `src/world.swt` (`ecs.world`) | Single audited unsafe kernel | Type-erased `Option[Column[T]]` heap slots behind monomorph-checked `ComponentId`s |

Every typed `World` operation (`register`, `insert`, `insert_or_return`, `remove`,
`get`, `get_copy`, `column_ref`, `column_mut`, `take_column`, `restore_column`)
verifies a compile-time monomorph fingerprint (`@layout_hash(T)`, `@size_of(T)`,
`@align_of(T)`, `@type_name(T)`) before touching an erased column pointer. Passing a
mismatched `ComponentId` — even between two structs with identical field layout —
returns `none` or `false` safely and never causes undefined behavior.

## Pack-Based `Query[...Ts: Component]` API

Phase 1 pack types and template-element splices remove Sweat's 4-parameter non-pack
generic cliff, allowing arbitrary-arity queries up to 32 components:

```sweat
use ecs (Component, EMPTY_SENTINEL)
use ecs.query (Query, QueryCb, run_query, smallest_of5, unpack_col)
use ecs.world (World, insert, register, restore_column, take_column)
use std.rt (to_usize)

struct Pos { pub x: Int }
struct Vel { pub dx: Int }
struct Hp { pub val: Int }
struct Armor { pub def: Int }
struct Team { pub id: Int }

impl Component for Pos {}
impl Component for Vel {}
impl Component for Hp {}
impl Component for Armor {}
impl Component for Team {}

struct CombatTick { pub hits: USize }
impl QueryCb[Query[Pos, Vel, Hp, Armor, Team]] for CombatTick {
  fn run(inout self, inout q: Query[Pos, Vel, Hp, Armor, Team]) {
    let n = q.cols.0.dense.len()
    for i in 0usize..n {
      let slot = q.cols.0.dense_ent[i]
      let i1 = q.cols.1.dense_index_raw(slot)
      if i1 == EMPTY_SENTINEL { continue }
      let i2 = q.cols.2.dense_index_raw(slot)
      if i2 == EMPTY_SENTINEL { continue }
      let i3 = q.cols.3.dense_index_raw(slot)
      if i3 == EMPTY_SENTINEL { continue }
      let i4 = q.cols.4.dense_index_raw(slot)
      if i4 == EMPTY_SENTINEL { continue }
      q.cols.0.dense[i].x += q.cols.1.dense[to_usize(i1)].dx
        + q.cols.2.dense[to_usize(i2)].val
        + q.cols.3.dense[to_usize(i3)].def
        + q.cols.4.dense[to_usize(i4)].id
      self.hits += 1usize
    }
  }
}
```

- Direct 1..4 component joins (`query1`, `query2`, `query2_mut_read`, `query2_with`,
  `query2_without`, `query3`, `query4`, `Query1Cb`..`Query4Cb`) automatically select
  the smallest dense column as the outer loop driver (`smallest_of2`..`smallest_of5`).
- `Query2MutReadCb` / `run_query2_mut_read` borrows read-only columns via `ref`,
  avoiding Copy-on-Write uniqueness checks on unmodified columns in tight loops.
- `With[T]` / `Without[T]` and zero-copy `has_with` / `has_without` filter queries
  in O(1) via `Column.has_slot`.

## Structural-Change Safe-Point Rule

While any column is checked out from a `World` (`take_column`, `column_mut`, or an
active `run_query*` call), `World.checked_out_count() > 0` and structural mutations
(`spawn_entity`, `despawn`, `sort_columns`, `clear`) safely refuse (`none` / `false`).
Attempting to check out the same `ComponentId` twice also returns `none`, preventing
mutable aliasing across columns.

Queue structural and component mutations during system execution and flush them at
stage boundaries in strict FIFO order:

- `Commands` buffers interleaved `spawn_entity` and `despawn` operations into a FIFO
  `CmdBuf[WorldCmd]`, flushed via `world.flush_commands(inout cmds)`.
- `CmdBuf[T]` drains via index-iterated tombstone `std.mem.replace(..., Option.none)`,
  preserving FIFO order, move-only `resource` payloads, and backing capacity (zero
  steady-state allocations).
- `EventRing[T]` is a fixed-capacity overwrite-oldest ring buffer with zero
  steady-state allocations.
- `Schedule` organizes systems into ordered stages and rejects overlapping component
  write-sets within any stage (`ScheduleError.write_conflict`), plus optional
  read-write disjointness in `add_parallel_stage` (`ScheduleError.read_write_conflict`).

## Move-Only `resource` + `Drop` Components

`Column[T]`, `World`, `CmdBuf[T]`, and `EventRing[T]` support move-only `resource`
components implementing `Drop`:

- Insertion, overwrite, O(1) swap-remove, in-place `sort_by_slot` (using a zero-copy
  `pop`/`replace`/`push` swap in safe `@forbid(unsafe)` code), `despawn`, and `World`
  drop all maintain exact drop accounting (`drops == inserts - alive`).
- `insert_or_return` hands a move-only payload back on refusal instead of dropping it.
- Reading by value (`get` / `get_copy`) on a move-only `T` is statically rejected by
  the compiler (`E1044`); mutate in place via `column_mut` / `Query` or extract via
  `remove`.

## Determinism Contract

Swap-remove depends on removal order, so dense column ordering can diverge across
mutation histories. Calling `Column.sort_by_slot()` or `World.sort_columns()` runs
an in-place, zero-allocation heapsort (with an O(n) already-sorted fast path) that
canonicalizes every dense array into ascending `dense_ent` slot order.

`World.encode_state()` serializes the world tag, tick, live/retired counts, live
`slot:generation` handles, and each column's slot list into canonical JSON. This
integrates directly with `packages/simulation` (`Model.snapshot` + `--replay-record
--twice`, and `StateModel.encode` for explicit-state BFS deduplication).

## Limits

- **Slots per world**: `16,777,215` (`MAX_SLOTS = 0x00FF_FFFF`, 24-bit slot index).
- **World tags**: `255` distinct non-zero tags (`1..=255`; `0` reserved for `NIL`).
- **Generations per slot**: `4,294,967,295` (`U32.max`); slots permanently retire at
  `U32.max` and never wrap back to `0`.
- **Pack query arity**: up to `32` components per `Query[...Ts: Component]` (Phase 1
  compiler pack cap).
- **Threading**: `World` and `Column[T]` are single-owner resources; share across OS
  threads only through explicit synchronization.

## Benchmarks

`packages/ecs/bench` (`@forbid(unsafe)`) compares `packages/ecs` against two
hand-rolled baselines at `10,000` and `100,000` entities (median of 7 timed runs
after 1 warmup; setup and printing excluded; bit-identical checksums verified across
all three implementations and across both targets; `0` heap allocations asserted in
steady-state S2, S3, and S4):

- **B1 SoA**: hand-rolled parallel `List[Pos]` / `List[Vel]` with manual O(1) swap-remove.
- **B2 AoS**: `List[Body{pos, vel, active, frozen}]` with manual O(1) swap-remove.
- **S1**: spawn (`Pos` + `Vel` insert into pre-reserved storage) — ns/spawn.
- **S2**: 2-component `dt` integration (`run_query2_mut_read`) — ns/entity.
- **S3**: steady-state churn (despawn + respawn + reinsert 10%/iter) — ns/op.
- **S4**: pack-backed `Query[Pos, Vel, Active, Frozen]` with `With[Active]` (25%)
  and `Without[Frozen]` (5%) using smallest-dense-column driver — ns/entity.

### Native x86-64 (`--release`)

| Entities | Scenario | ECS (ns/op) | B1 SoA (ns/op) | B2 AoS (ns/op) | ECS / B1 | ECS / B2 | Steady Allocs |
|---:|---|---:|---:|---:|---:|---:|---:|
| 10,000 | S1 (spawn) | 144.76 | 14.04 | 6.88 | 10.31x | 21.04x | 0 |
| 10,000 | S2 (iterate 2c) | 5.15 | 3.06 | 3.64 | 1.68x | 1.41x | 0 |
| 10,000 | S3 (churn 10%) | 288.46 | 23.60 | 17.31 | 12.22x | 16.67x | 0 |
| 10,000 | S4 (With/Without) | 1.57 | 1.09 | 1.44 | 1.44x | 1.09x | 0 |
| 100,000 | S1 (spawn) | 146.94 | 14.17 | 8.32 | 10.37x | 17.65x | 0 |
| 100,000 | S2 (iterate 2c) | 5.21 | 3.06 | 3.66 | 1.70x | 1.42x | 0 |
| 100,000 | S3 (churn 10%) | 289.91 | 28.10 | 17.55 | 10.32x | 16.52x | 0 |
| 100,000 | S4 (With/Without) | 1.72 | 1.14 | 1.51 | 1.50x | 1.14x | 0 |

### WebAssembly (`--target wasm32 --release`, Node WASI Preview 1)

| Entities | Scenario | ECS (ns/op) | B1 SoA (ns/op) | B2 AoS (ns/op) | ECS / B1 | ECS / B2 | Steady Allocs |
|---:|---|---:|---:|---:|---:|---:|---:|
| 10,000 | S1 (spawn) | 365.00 | 15.82 | 15.19 | 23.08x | 24.03x | 0 |
| 10,000 | S2 (iterate 2c) | 11.64 | 11.83 | 12.35 | 0.98x | 0.94x | 0 |
| 10,000 | S3 (churn 10%) | 764.21 | 96.20 | 73.43 | 7.94x | 10.41x | 0 |
| 10,000 | S4 (With/Without) | 2.80 | 6.86 | 5.47 | 0.41x | 0.51x | 0 |
| 100,000 | S1 (spawn) | 356.58 | 15.43 | 14.81 | 23.11x | 24.08x | 0 |
| 100,000 | S2 (iterate 2c) | 11.63 | 6.98 | 7.36 | 1.67x | 1.58x | 0 |
| 100,000 | S3 (churn 10%) | 743.00 | 72.08 | 54.06 | 10.31x | 13.74x | 0 |
| 100,000 | S4 (With/Without) | 3.33 | 3.04 | 2.79 | 1.10x | 1.19x | 0 |

Notes on benchmark trade-offs:
- S2 and S4 achieve ~1.4x–1.7x of hand-rolled SoA on native x86-64 (and beat both
  hand-rolled baselines on wasm32 10k S2 and S4 via smallest-dense-column sparse
  driving) with zero steady-state heap allocations.
- S1 and S3 exercise single-entity type-erased `World` checkout/insert/despawn
  (moving the 104-byte `Option[Column[T]]` header per component op + generational
  slot tracking + multi-column despawn dispatch), whereas B1/B2 push directly into
  known-type lists without entity generations or type erasure.

## Verification

```sh
./build/sweat-stage2 check packages/ecs
./build/sweat-stage2 lint packages/ecs
./build/sweat-stage2 test packages/ecs --check-leaks --report-allocs
./build/sweat-stage2 test packages/ecs --filter zero_alloc --max-allocs 0
python3 tests/test_ecs.py
```
