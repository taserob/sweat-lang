# Heap allocation budgets in unit tests

Use `sweat test --max-allocs N` to cap each selected test at N calls to the
Sweat heap allocator. A limit of zero catches even one temporary allocation.
For example, these commands exercise the frame tests and then the complete pool
package with different limits.

```sh
sweat test packages/pool --filter frame --max-allocs 10 --check-leaks
sweat test packages/pool --max-allocs=4100 --json
```

The first call beyond the limit stops the test. The command exits with status
1. JSON failures include `"reason":"allocation_limit"`, `max_allocs`, and the
one-based `allocation_attempt`. A budget failure takes precedence over
`@should_panic`. While the option is active, the runner reserves child exit
status 86 for that failure.

The counter starts just before the test runs and includes fixture setup, helpers,
cleanup, and threads in that process. Freeing a block leaves the count unchanged.
Each parallel test gets its own budget. Direct memory mappings, `Buf` storage,
foreign allocators and separate processes fall outside the count. Changing the
target or optimization level may change how many allocations the program makes.

Use `--check-leaks` to check for live heap blocks after normal return. Use
`@realtime` for compile-time checks on a function. To measure only part of a
test, compare `std.rt.heap_alloc_count()` before and after that section.

The limit accepts decimal integers from 0 through 9223372036854775807.
It requires native unit tests with the built-in allocator. It supports
`--workspace`, filters, parallel jobs and coverage. It cannot be combined
with `--doc`, `--list`, `--affected`, `--stage0`, `--race`, `--stress` or
`--fuzz`. Simulation arguments belong to the model program.
