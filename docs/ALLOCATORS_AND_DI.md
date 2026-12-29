# Explicit Allocators & Composable Effect-Based Dependency Injection

Sweat supports **both** first-class **Explicit Allocators** (`std.alloc`) and **Composable Effect-Based Dependency Injection** (`std.caps` + `std.alloc`), plus their direct synergy: injecting explicit allocators via `effect Alloc` *or* passing concrete allocators directly with zero handler overhead — all usable under `@forbid(unsafe)` and zero-libc across Linux x86-64, AArch64, and Wasm32.

---

## 1. Composable Effect-Polymorphic Dependency Injection (`std.caps`)

All capability handlers in `std.caps` (and `std.alloc`) are row-polymorphic over an arbitrary residual effect row `[T, effect E]`:

```text
pub fn with_fixed_clock[T, effect E](ref clock: FakeClock, body: fn() Clock, E -> T) E -> T
pub fn with_capture_logger[T, effect E](ref cap: LogCapture, body: fn() Logger, E -> T) E -> T
pub fn provide[T, R, effect E](value: T, body: fn() Ask[T], E -> R) E -> R
```

When a handler discharges one effect (e.g. `Clock`), Sweat automatically subtracts `Clock` from the callback's effect set to infer `E`. That lets you freely nest any number of built-in capabilities, `Ask[T]`/`State[T]` dependencies, `Alloc` handlers, and custom user-defined service effects without explicit type annotations:

```swt
@forbid(unsafe)
use std.caps (
  Clock, Logger, FileSystem, FakeClock, LogCapture, MemoryFs,
  Ask, ask, provide, log_info,
  with_fixed_clock, with_capture_logger, with_memory_fs
)
use std.alloc (Alloc, AllocTracker, with_alloc_tracker, AllocBytes)

effect Db { fn fetch(key: String) -> Option[String] }

fn with_mem_db[T, effect E](ref rows: Map[String, String], body: fn() Db, E -> T) E -> T {
  handle { body() } with Db { fn fetch(k, resume) { resume(rows.get(k)) } }
}

fn run_test(ref rows: Map[String, String]) -> String {
  let clk = FakeClock.new(1000u64, 500u64)
  let logs = LogCapture.new()
  let fs = MemoryFs.new()
  let tracker = AllocTracker.new()

  let out = provide("tenant-a", fn() {
    with_fixed_clock(clk, fn() {
      with_capture_logger(logs, fn() {
        with_memory_fs(fs, fn() {
          with_mem_db(rows, fn() {
            with_alloc_tracker(tracker, fn() {
              let tenant = ask.[String]()
              let ts = perform Clock.monotonic_ns()
              let row = perform Db.fetch("k") else "none"
              log_info("{tenant}:ts={ts}:row={row}")
              var buf = AllocBytes.from_str(tenant) else { return "oom" }
              defer { (inout buf).free() }
              let _ = (inout buf).append_str(":{row}")
              buf.to_string()
            })
          })
        })
      })
    })
  })
  tracker.assert_no_leaks()
  out
}
```

### Built-In DI Combinators (`std.caps`)

| Combinator | Effect Discharged | Preserves `effect E` |
|---|---|---|
| `provide(val, body)` / `ask[T]()` | `Ask[T]` (reader DI, distinct types compose) | Yes |
| `provide_state(init, body)` / `get_state` / `set_state` | `State[T]` (returns `(result, final_state)`) | Yes |
| `with_fixed_clock` / `provide_clock` / `with_system_clock` | `Clock` | Yes |
| `with_seeded_random` / `provide_random` / `with_os_random` | `Random` | Yes |
| `with_capture_logger` / `provide_logger` / `provide_null_logger` / `with_std_logger` | `Logger` | Yes |
| `with_memory_fs` / `provide_fs` / `with_real_fs[_bounded]` | `FileSystem` | Yes |
| `with_fake_environment` / `provide_env` / `with_real_environment[_bounded]` | `Environment` | Yes |
| `with_fake_console` / `provide_console` / `with_real_console[_bounded]` | `Console` | Yes |
| `with_replay_storage` / `provide_storage` | `Storage` | Yes |
| `with_mock_caps` / `with_system_caps` | `{Clock, Random, Logger, FileSystem}` | Yes |

Inner handlers override outer handlers for their lexical scope and automatically restore the outer handler on exit. Any unhandled effect escaping the stack is statically rejected with **`E0801`**.

---

## 2. First-Class Explicit Allocators (`std.alloc`)

### Safe Core Abstractions (`@forbid(unsafe)` Compatible)

- **`Layout`**: `{ size: USize, align: USize }` with checked `Layout.new(size, align)`, `Layout.bytes(n)`, `Layout.of[T]()`, `Layout.array[T](count)`, `is_valid()`, and `padded_size()`. Rejects non-power-of-two alignments and size overflows with `AllocError.invalid_layout`.
- **`AllocError`**: `out_of_memory | invalid_layout | budget_exceeded | unsupported`.
- **`AllocBlock`**: opaque handle with private raw pointer so `@forbid(unsafe)` code can pass, inspect (`size()`, `align()`, `addr()`), and read/write bounds-checked bytes without `unsafe`. Low-level systems code may opt into `unsafe` `as_ptr()` / `from_raw()`.
- **`trait Allocator`**:
  ```text
  pub trait Allocator {
    fn alloc(inout self, layout: Layout) -> Result[AllocBlock, AllocError]
    fn alloc_zeroed(inout self, layout: Layout) -> Result[AllocBlock, AllocError]
    fn realloc(inout self, block: AllocBlock, new_layout: Layout) -> Result[AllocBlock, AllocError]
    fn dealloc(inout self, block: AllocBlock) -> Unit
  }
  ```

### Concrete Allocators (Zero-Libc, Native + Wasm32)

1. **`SystemAllocator`**: delegates to Sweat's zero-libc runtime slab/mmap allocator. Zero header overhead for `align <= 8`, aligned back-pointer header for arbitrary over-aligned layouts (16, 32, 64, 4096, ...), and zero heap calls for zero-sized layouts.
2. **`BumpAllocator` / `ArenaAllocator`**: O(1) bump allocation, `checkpoint()` / `rollback()` / `reset()`, in-place tip `realloc`, `high_water()`, and O(1) `Drop` teardown.
3. **`FixedBufferAllocator` & `StackBufferAllocator[B]`**: bounded fixed buffers with **zero syscalls** and **zero global heap allocations** during operations, LIFO tip reclamation on `dealloc`, and deterministic `AllocError.out_of_memory` when full. `StackBufferAllocator[[U8; 1024]]` stores its buffer inline on the stack and is **compiler-verified `@realtime`** end-to-end.
4. **`TrackingAllocator[A]` & `AllocTracker`**: records `total_allocs`, `total_frees`, `total_reallocs`, `live_allocs`, `total_bytes_allocated`, `total_bytes_freed`, `active_bytes`, `peak_bytes`, `failed_allocs`, plus `has_leaks()`, `check_leaks()`, and `assert_no_leaks()`.
5. **`FailingAllocator[A]` & `AllocFault`**: deterministic fault injection via `fail_after(n)` (`AllocError.out_of_memory`), `with_byte_budget(max_bytes)` (`AllocError.budget_exceeded`), `with_limits(...)`, `always_fail`, and `reset_fault(...)`.

### Two Ways to Use Explicit-Allocator Containers

`AllocBytes`, `AllocList[T]` (alias `AllocVec[T]`), and `AllocBox[T]` work identically for scalars, structs, and heap-managed values (`String`, `Bytes`, nested containers) with zero leaks:

- **Direct Explicit Allocator Passing (Zero Handler Overhead, Monomorphized `[A: Allocator]`)**:
  ```swt
  use std.alloc (BumpAllocator, AllocList, alloc_list_push, alloc_list_free)

  fn direct_example() -> Unit {
    var bump = BumpAllocator.new(4096usize)
    var xs: AllocList[String] = AllocList.new()
    let _ = alloc_list_push(inout xs, inout bump, "fast")
    alloc_list_free(inout xs, inout bump)
  }
  ```
- **Effect-Injected Allocation (`effect Alloc` DI)**:
  ```swt
  use std.alloc (Alloc, AllocError, AllocList)

  fn build_items() Alloc -> Result[String, AllocError] {
    var xs: AllocList[String] = match AllocList.[String].with_capacity(4usize) {
      .ok(v) { v }
      .err(e) { return Result.err(e) }
    }
    defer { (inout xs).free() }
    match (inout xs).push("injected") { .ok(_) {} .err(e) { return Result.err(e) } }
    Result.ok(xs.get(0usize) else "")
  }
  ```

---

## 3. DI × Explicit Allocators Synergy (`effect Alloc`)

Services declare their exact dependencies in their effect row — including `Alloc`:

```text
fn handle_request(req_id: String, ref items: List[String]) Clock, Logger, Alloc -> Result[String, AppError]
```

Tests and production binaries then inject any allocation strategy without touching `handle_request`:

| Scenario | Handler Composition | What It Proves |
|---|---|---|
| Leak & budget verification | `with_fixed_clock` + `with_capture_logger` + `with_alloc_tracker` | Exact `peak_bytes`, 0 leaks (`assert_no_leaks()`) |
| Exhaustive OOM testing | `with_fixed_clock` + `with_capture_logger` + `with_alloc_fault(AllocFault.fail_after(k))` | Graceful `AppError.oom` and 0 leaks at every failure point `k` |
| Strict byte ceiling | `with_budget_alloc(max_bytes, ...)` | Deterministic `AllocError.budget_exceeded` |
| O(1) request arena | `with_bump_alloc(4096usize, ...)` | Zero per-object free cost, O(1) arena teardown |
| Fixed-memory sandbox | `with_fixed_alloc(4096usize, ...)` | Bounded memory, zero syscalls during request |
| Custom `@forbid(unsafe)` allocator | `with_allocator(inout my_alloc, ...)` | Lifts any `A: Allocator` into `effect Alloc` |
| Production | `with_system_clock` + `with_std_logger` + `with_system_alloc` | Zero-libc slab/mmap runtime |

Because `std.alloc` is lazily loaded only when imported or named, programs that do not use `std.alloc` incur **0 bytes** of binary size overhead (`examples/hello --strip` remains 840 B on x86-64 and 792 B on AArch64).

---

## Verification

```sh
python3 tests/test_di_alloc.py --compiler ./build/sweat-stage2
```
