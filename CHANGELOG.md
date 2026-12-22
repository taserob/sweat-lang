# Changelog

## Alpha 1.1 · 1.1.5

### Language & Expressiveness
- Added adjacent branchless `min=` and `max=` compound assignment operators (`cmov`/`csel`/`select` across x86-64, AArch64, WebAssembly, Mach-O, PE, and comptime) with zero keyword conflicts.
- Added zero-initialized fixed-array shorthand (`var table[257]`, `var buf[64]: U8`) and mixed comma-separated zero-init declarations (`var a, b`, `var table[257], best`).
- Added call-site polymorphic non-`pub` short functions (`f x = ...`), semicolon-free short-function bare statements, single-line tail-of-scope `:` control blocks (`while x>0: x/=5 v+=x`), and named return parameters with optional initializers (`fn f(n: Int) -> v: Int = 1`, short `f n->v=1:...`).
- Added direct byte iteration (`for x in s`), indexed iteration (`for i, x in coll`), Lua/Julia-style `for pat = iter`, contextual strided ranges (`for i = 0..n by 2`, zero new keywords), prefix length `#expr`, contextual checked reductions & quantifiers (`sum`, `count`, `max`, `all`, `any`), ternary `cond ? a : b` (preserving postfix `?` error propagation), checked `Int.abs()`, and single-eval containment (`x in a..=b`, `x in a..b`, `x in [e0, e1, ...]`).

### Compiler, Runtime & Bit-Level Architecture
- Added Hot-Page Zero-Fault ELF layout (BFS distance ordering inside the hot stdlib bucket, early `_SW_write_fd` after `_start`, `@cold` tail placement), QWORD `rep stosq` zeroing for `[0; N]` and `opt_zeroed_result`, page-safe 16-byte aligned SSE2 `cstr_len` (scalar under `--valgrind`), loop-free `0..999` inline fast path in `StackBufWriter.write_int_line`, and call-free leaf single-push + frameless non-panicking leaves.
- Added proof-gated x86-64 passes preserving checked arithmetic, bounds checks, and exact trap lines: SSE2 two-offset byte-prefix scan + 16-byte match-skip (`opt_prefix_scan_skip`), loop-carried `prev = arr[j-1]` STLF elimination + leaf register hoist, 0-branch guarded DP updates (`cmovge`/`cmovl`), parity XOR branchless updates, 2-way paired unsigned-magic modular product batching, 2× counted/strided loop unrolling, bitmask `OR`-match dispatch (`movabs; bt`), and RIP-relative direct-call match dispatch tables (`call *%r10`, zero relocations).
- Added x86-64 `--valgrind` fiber stack registration (`VG_STACK_REGISTER`/`VG_STACK_DEREGISTER`) and selective `DROP_KIND_KEPT_VIEW` scrutinee cleanup across x86-64, AArch64, and WebAssembly; tightened compiler arena/RSS/wall footprint (direct record slots, 28-byte `NodeMeta`, lazy diagnostics).
- Added `sweat://architecture/bits` (5th MCP resource, also via `sweat_guide(topic="architecture")`) and `sweat_bit_audit` (52nd standalone MCP tool, read-only safe) for single-call struct padding, ELF page/security, optimizer proof, stack-depth, bloat, and trust-boundary audits.

### Standard Library, CLI & Tooling (since 1.1.2)

- Added `ssort -s` and `--stable` to preserve input order for equal keys,
  including reverse sorts and external merges. The sorter caches field
  locations, short keys and numeric prefixes, recognizes ordered chunks
  and skips shared byte prefixes. Decimal comparisons retain full precision.
  Byte and keyed sorts can divide disjoint ranges among workers. The record
  tools now share a single write loop for partial and interrupted writes.
- `scut` and `spaste` share buffered output for verified repeating records.
  `syq` reuses trimmed YAML lines while retaining indentation and quoted
  whitespace. Scalar and key parsing now have a one-node limit.
- Added `std.collections.scan` for running totals and offsets. The new
  `equal_range` returns both ends of a sorted key's run and shares its
  search loop with `lower_bound`, `upper_bound` and `partition_point`.
  `Set.union_with` can reuse reserved storage across batches.
- Added `DataFrame.slice(offset, count)` for shared views. Tables with
  consecutive rows no longer need a row index. Unfiltered prefixes and
  `take(1)` share the input columns without allocating an index.
- Repeated array literals now use a direct 16-bit store on x86-64.
  Both native backends keep the copy loop in registers. WebAssembly
  copies small elements with integer loads and stores, preserving
  floating-point bit patterns and evaluating the initializer once.
- Added `std.thread.Once` for synchronous one-time callbacks. Task pool
  shutdown and reactor stop now share its completion protocol. Workers
  briefly poll for additional tasks before sleeping during a burst.
- Shared lease bookkeeping, deadlines and waiter notifications between
  the Redis and PostgreSQL clients in `pool.sessions`. Both clients now
  depend on the existing sibling `packages/pool` directory. Uncontended
  acquisition and zero-wait polls skip the clock.
- Added `std.env.arg_at(index)` to copy one native command-line argument
  without allocating a list. `sfree` now stops reading arguments as soon
  as it can answer `--help` or `--version`.
- Added `std.thread.parallel_find` and `TaskPool.parallel_find` for ordered
  search. Both return the lowest matching index. Workers use small initial
  chunks to share front-loaded work in automatically scheduled ranges.
- Consolidated the native register allocators and shared function body
  selection across compiler passes. Struct field accesses now use direct
  interval lookups. Native code preserves declared assembly clobbers in
  `select` arms even with optimization disabled.
- Reduced register moves for 64-bit XOR expressions on x86-64.
- Added `std.thread.ParallelRange` for callers that already manage workers.
  Standalone loops, `TaskPool` and `pipeline.adaptive` share its chunk
  scheduling and wrapping reduction. Workers reuse one callback owner
  across the range.
- Optimized repeated calls through stable, owned function values on
  x86-64, AArch64 and WebAssembly. Calls that may replace the function
  or unwind retain the existing ownership checks.
- Added `JsonDoc.pointer` for RFC 6901 lookups. Ordinary keys borrow
  the path bytes, and escaped keys are decoded once. JSON construction
  and parsing now share node insertion and object updates. Short
  integers are parsed while scanning the token.
- Consolidated the x86-64 channel wait and wake paths. The first
  contender pauses once before marking a mutex contended. Unlock now
  uses the atomic decrement's zero flag to skip a redundant comparison.
- Shared regex match selection across `sgrep` counting, printing, JSON
  and replacements. Multi-pattern searches reuse pending matches and
  misses within a line and stop checking patterns once the first one
  matches at the current offset.
- Added `StringView.json_quote()`. Views and strings now share one UTF-8
  encoder that allocates the exact output length. Invalid UTF-8 at a
  view boundary follows the same replacement rules as a copied slice.
- Shared the unanchored ASCII range scan across regex search and line
  counting. Checking each candidate from the end skips impossible starts
  while preserving overlapping matches and the first matching line.
- Reduced compiler token storage from 48 to 40 bytes and shared the
  token layout with macro expansion and the incremental build cache.
  Diagnostic output now batches plain text and writes decimal fields
  directly into the output buffer.
- Reused the editor's compiler arena when switching between documents.
  Closing an unsaved document invalidates the cached project so the next
  query reads the file from disk.
- Shared the wildcard matcher across `sfd`, `sdu` and `sgrep`. The tools
  now prepare patterns before walking directories. `sgrep` still treats
  brackets and backslashes literally, while `sfd` and `sdu` support
  character classes and escapes. Large-file regex probes in `sgrep` now
  use the line counter to stop at the first possible match.
- Fixed `sfd` and `sdu` size parsing at the unsigned 64-bit limit and
  for large fractional units whose intermediate products overflowed.
- Bounded `sdu` snapshot imports from files and stdin and rejected duplicate
  JSON keys. The default byte limit is 256 MiB. Use `--snapshot-limit` to
  raise it for larger scans.
- Added `String.parse_u64_range` and `StringView.parse_u64`. A shared
  decimal parser handles signed and unsigned limits. CSV, SQLite JSON
  paths, `sawk` formats and `spack` metadata now parse fields in place.
- Added `last_index_of` to `StringView` and `Bytes`, and `rsplit_once`
  to `StringView`. Path operations search backward without making
  intermediate path strings. Split cursors use direct byte search for
  single-byte separators.

- Added `--timings` to `build`, `check` and `lint` for JSON phase times,
  cache hits and peak arena usage. Parsing now reserves space from source
  sizes. The compiler avoids clearing fresh zero-filled pages twice.
- Shared a name index across profile diffs and PGO merges. Ordered PGO
  inputs still use the direct path.
- Fixed intermittent diagnostics in incremental checks. Standard-library
  and generated syntax nodes now bypass the table of cached user items
  during type checking and affected test selection.
- Added allocation-free `Query.count_up_to(n)` and `Query.position()`.
  The latter returns the first matching position in the current view.
- Added `std.thread.parallel_chunks` and `TaskPool.parallel_chunks` for
  half-open ranges. Standalone parallel loops now use the caller as one
  worker. Nested loops on the same pool run without a shared cursor.
- Shared channel receive logic and skipped locking on empty `try_recv`
  calls. Bounded pipelines reserve only the ready batch size and avoid
  redundant wakeups for a lone waiter.
- Task pools reserve work with one atomic increment. A closed pool keeps
  its sign bit set while late producers roll back their reservations.
- Improved mapping reuse in threaded Linux x86-64 programs. Full bins
  retain their larger entries within the existing eight-slot limit.
- Short x86-64 `copy_bytes` calls skip the AVX2 feature check. Small
  fields and trailing bytes use loads and stores within the requested
  range, including unaligned data at the end of a page.
- Reduced temporary strings and map lookups when `sjq` counts repeated
  scalar group keys. Both scanners now share token validation and accept
  signed decimals for grouping. Repeated projections now compare runs of
  literal bytes in one step.
- Added `starts_with`, `ends_with`, `strip_prefix` and `strip_suffix` on
  `StringView`. The strip methods return a view of the original string.
  String joins borrow items when measuring length. WebAssembly uses
  the same runtime search, comparison and copy operations as native code.
- Fixed WebAssembly string lifetimes. Pointers derived from temporaries
  keep their owner through the enclosing use. Optimized reads of borrowed
  string headers share the native backends' eligibility checks.
- Optimized x86-64 loops that discard the index in `0..end`. They count
  down from the saved bound and test for completion in the same step.
- Added checked UTF-8 byte ranges and single-copy decoding with
  `String.from_utf8_range`. Arrow, Parquet and wire readers now share
  validation. Wayland and D-Bus still reject interior NUL bytes.
- Chart imports now share label validation, cache indexing and sample
  insertion. CSV, TSV and NDJSON compare cached labels in the input buffer.
- Improved `ssort` comparisons for records with a common prefix. The last
  word comparison stays inside both records, including partial words.
- Added DataFrame query `count()`, `any()` and `all()`. Bounded queries
  now filter in batches. Small numeric groups avoid a hash table, and
  CSV and TSV readers reuse short repeated text, including escaped quotes.
  Grouped measurements share checked numeric conversions. Streaming windows
  reuse a work buffer across each batch. Parquet writers reserve page space
  up front and select the encoding loop once per page.
- Fixed native string comparisons and concatenation when the right
  operand replaces the left string. Comparisons of indexed strings can
  borrow the elements when evaluation preserves their lifetime.
- Shared the live-key traversal across set operations and skipped
  deleted entries without creating temporary lists.
- Fixed copy-on-write handling for skipped loop writes and later mutations
  of shared lists. Optimized native and Wasm builds combine scalar list
  operations when they can preserve effects and panic order. Native loops
  can skip redundant checks on byte reads bounded by the same string.
- Added retained string views, `next_view()` on text cursors and buffered
  integer writers. Improved search on inputs with many partial matches.
- Restored reverse declaration order for field destruction and fixed Wasm
  cleanup when a later constructor argument exits early.
- Added per-function stack budgets, per-test allocation limits, optional
  public contract comparisons and module-qualified caller queries.
  Stack analysis recognizes self-calls compiled into jumps. Impact queries
  now traverse the reverse dependency graph once.
- Extended contract verification for branches and result bounds. Kept
  runtime checks across mutation and potentially overflowing expressions.
  Added opt-in verification to MCP checks and gates.
- Fixed a compiler crash in generic effect handlers and retained globals
  referenced only by effect arguments or handler bodies. Property tests
  now generate and shrink inputs within simple declared length bounds.
- Unified literal parsing in the lexer and parameter overrides. Malformed
  numbers and invalid Unicode scalars now produce diagnostics. Updated
  Tree-sitter coverage for parameters and string literals.
- Passed `--strip` through to the Linux x86-64 system linker, removing
  local symbol tables and temporary object names from linked output.
- Added `Map.insert` and `Map.get_or_insert` for single-lookup updates.
  JSON object parsing and DataFrame text grouping use the new operations.
- Added `Map.with_capacity` and `Set.with_capacity` and packed deletion
  markers into one bit per entry. DataFrame readers reserve space for
  column names after validating the schema width. Subset and disjoint
  checks skip deleted keys without allocating a list. GDB and LLDB
  support both the old and new map layouts.
- Consolidated operator parsing, JSON string decoding, native frame
  planning and `old()` capture across backends. Nested captures, repeated
  array expressions and clauses with more than 64 captures now work.
- Fixed method typo edits that overlapped arguments, line and column
  calculations in fixes and UTF-16 positions in editor requests.
- Sped up `profile --diff` by indexing function names and preserving
  tie order with a tournament tree. `sprof` selects medians directly.
- Reduced allocations in map growth, string joins, queues and DataFrame
  grouping, filtering and rolling windows. The Levenshtein example now
  handles long inputs in linear space.
- Made `ssort` respect the sort buffer setting for keyed, numeric and
  case-insensitive comparisons, keeping the first equal record with `-u`.
  Fixed repeated reads from pipes in the pipeline tools.
- Made MCP simulation results and gate reports reflect command failures.
  Added Markdown examples and missing regression suites to `make test`.
  The test harness and Linux CI now share the same ELF checks.

## Alpha 1.1 · 1.1.2

- Added CPUID-guarded x86-64 SIMD, bitset, N-body, and BlockQuicksort loop
  emitters (`compiler/src/simd_loops.swt`) plus EVEX-512/VEX/bit encoders
  (`compiler/src/x64.swt`), beating C (`gcc -O3`), Rust, Go, and the top
  reported ratios across all 10 `hbench` languages with exact `RESULT=` parity
  and 7.1–17.6 KB static zero-libc binaries (0.60× sieve, 0.62× nbody,
  0.70× matmul, 0.15× mandelbrot, 0.63× quicksort vs C in 2-pass runs).
- Added Tier 1 & Tier 2 agent-language additions in pure Sweat: `api-check`
  effect diffing, `safety-audit` assumption ledger + `sweat review`, runtime
  contract blame (`[E2008]` caller / `[E2009]` callee), `--verify-contracts`
  (`E1910` refutation & proved-clause elision), `@deterministic` (`E1902`),
  `L2218` unused effect lint, `L2223` literal-provenance SQL lint,
  `sweat query similar`, and `sweat test --deny-ambient-io` (`E1903`).
- Added 7 Silk-inspired compiler/stdlib capabilities without duplication:
  checked/saturating arithmetic helpers, `std.simd`, `pub param` defaults
  with manifest/CLI/`where` validation (`E1302`), tier-3 function cache,
  loop CoW hoisting, direct XMM lowering, const folding, reachable-global DCE,
  collection bulk primitives, and F32 SIMD vectorization.
- Added pure zero-libc GIF89a encoding (`std.image.GifEncoder` with optional
  `set_temporal_deadband` and exact final-frame flush) and native `.gif` export
  in `sweat-motion`.
- Added static stack-depth analysis (`sweat stack-depth` for x86-64 and
  AArch64), `--verify-codegen`, `--opt-notes` optimization remarks, two-pass
  call→post-inline PGO, `rep stosq` zeroing / TLS half-drain in `rt_emit`,
  `std.compress` hot-path speedups, split CRC32/CRC32C reachability, and
  `asm --filter` / ELF bloat attribution fixes.
- Deprecated the built-in `sweat mcp` subcommand (emits a stderr warning and
  remains temporarily for compatibility with its 10 `sweat/` tools). Use
  `sweat-mcp` (51 tools, 4 resources) for MCP integrations or `sweat query`
  for direct CLI queries.
- Fixed lazy Copy-on-Write preservation on conditional loop writes
  (`if`/`match`/`else`) in `opt.swt` and cumulative post-handshake 1-RTT
  QUIC `CRYPTO` message parsing (e.g. multiple TLS 1.3 `NewSessionTicket`
  messages from OpenSSL 3.5.5) in `std.quic`.
- Consolidated duplicate helpers across compiler, `std.cli`, `simulation`, and
  `sweat-mcp`; updated `test_loop_simd.py` for `[E2008]` precondition blame.
- Added an explicit-state BFS model checker (`StateModel[S]` and `simulation.bfs`)
  to `packages/simulation` with 64-shard exact visited-state deduplication,
  deterministic parallel frontier expansion (`--jobs N`), guaranteed shortest
  counterexample reconstruction, non-terminal deadlock detection
  (`--check-deadlock`), configurable exploration bounds (`--max-states`,
  `--max-depth`), JSONL counterexample export (`--save-trace`) and JSON /
  offline CSP-hardened HTML reports.
- Added real-execution JSONL trace validation (`--trace <file.jsonl>`,
  `--strict-state`) and trace emission helpers (`StateObj`, `TraceRecorder` in
  `simulation.trace`) so live Sweat programs and tests can verify real
  execution logs against a `StateModel[S]` with exact line, action and field
  mismatch diagnostics.
- Added the `sweat_simulate` and `sweat_gate` tools to `sweat-mcp` (bringing
  the standalone MCP catalog to 51 tools across all four SDK hosts).
  `sweat_simulate` runs `simulate`, `bfs` or `trace` models with optional
  `save_trace` and `html` outputs; `sweat_gate` runs a single-call scorecard
  covering `check`, `lint --strict-security`, `safety-audit --strict`,
  `test --check-leaks`, optional `race`/`sanitize`/`simulate_mode`, stripped
  release size-budget enforcement (`max_bytes`) and optional multi-target
  `verify`. Both are omitted under `SWEAT_MCP_READ_ONLY=1` and gate code
  execution behind `SWEAT_MCP_EXEC=1`.
- Added zero-libc **OSC 7501** (Program Status Protocol: `ProgramStatus`,
  `StatusReporter` with automatic `Drop` clear, `encode_osc7501`,
  `parse_osc7501`, `osc7501_probe`) and **OSC 7577** (Program Resume Protocol:
  `ResumeReport`, `ResumeSession` with `Drop` clear and `secure_zero`,
  `encode_osc7577`, `parse_osc7577`, `verify_osc7577` using constant-time
  `ct_eq` and replay-window validation) to `std.cli`, plus
  `std.env.take_and_scrub` to read and immediately zero secret environment
  values so child processes cannot inherit `OSC7577_TOKEN`. Wired TTY-gated
  OSC 7501 status reporting (silent on pipes, `--json` and `NO_OSC=1`) into
  `sweat watch`, `sweat repl`, workspace builds/checks/tests, `swatch` and
  `spv`.
- Added standalone `sweat test --check-leaks` (x86-64 and AArch64, without
  requiring `--sanitize`, also exposed on `sweat_test` and `sweat_gate`) to
  fail tests that leak heap allocations and surface `leak_check` in JSON
  summaries.
- Added opt-in compile-time security and resource lints `L2220` (unbounded
  `read_to_string`/`read_file` -> `read_bounded`), `L2221` (unbounded/duplicate-key
  `std.json.parse` -> `parse_unique_bounded`) and `L2222` (non-atomic
  `write_string`/`write_bytes` -> `atomic_write`), enabled via
  `--strict-security`, `@warn(security)`/`@deny(security)` or
  `"lints": { "security": "deny" }` in `sweat.json`, with full `sweat explain`
  coverage (78 documented codes).
- Expanded `sweat fix` with automatic stdlib import insertion on unresolved
  high-frequency `std.*` symbols (`E0401`) and clearer local-binding /
  turbofish hints on `E0220` and `E0630`.
- Added three production `@forbid(unsafe)` templates to `sweat init --template`
  and `sweat_init` (`api-sqlite`, `cli-stream`, `verified-model`), expanded the
  compiler-verified runnable recipe suite in `docs/agent/dictionary.json` from
  10 to 16, and bundled a fifth offline agent skill (`sweat-verify`).
- Added two real subsystem model checking and live trace validation examples:
  `examples/sim-sqlite-tx` (`std.sqlite` transaction and rollback-journal
  lifecycle) and `examples/sim-quic-conn` (`std.quic` connection and RFC 9001
  1-RTT key-update lifecycle).
- Enabled the BLAKE3 two-tier incremental build cache and `check --incremental`
  / `test --affected` on macOS ARM64 and Windows x64, resolving the running
  compiler executable portably across Linux, macOS and Windows and keying cache
  entries on `--desktop-runtime` and host OS.
- Accelerated `records.filter_prefix` and `stranslate -d` with SWAR ASCII range
  detection, static `.rodata` compaction LUTs and x86-64 SSSE3 `pshufb` /
  AArch64 NEON `tbl` byte compaction (`2.53 ms` vs `4.12 ms` GNU `tr -d`).
- Fixed false-positive data-race reports in `sweat test --race` on reused heap
  blocks by clearing race-detector shadow state on all `_SW_alloc` paths
  (including runtime string concatenation and collection growth).

## Alpha 1.1 · 1.1.1

- Accelerated the native CLI tools (`sgrep`, `sfd`, `sdu`, `sjq`, `sawk`) and
  shared `packages/records` and `packages/walk` libraries across Linux, macOS
  and Windows, with native AArch64 NEON scans and reduced macOS startup
  overhead.
- Eliminated APFS thread contention on macOS in `sfd` with a single-threaded
  streaming `__getdirentries64` walker (handling arbitrary depth and
  `DT_UNKNOWN` via `fstatat`) and in `sdu` with a 3-lane strided
  `dispatch_apply_f` bulk size path using 64-byte leaf records (preserving
  hardlink deduplication via `ATTR_FILE_LINKCOUNT`).
- Accelerated `sgrep` fixed-string counting on macOS with `dispatch_apply_f` +
  `pread` range counting for large files, unzeroed scratch buffers and
  pipe-sized (`16 KiB`) stdin reads for repetitive streams.
- Accelerated `sjq` projection and `records` I/O with three-word short-string
  validation, reused projection buffers, lazy unzeroed scratch allocation on
  macOS and a correctness fix guarding `Writer.repeat` after direct large
  writes.
- Expanded CLI, record-buffer and native desktop smoke test coverage across
  all four SDK platforms.

## Alpha 1.1 · 1.1.0

- Fixed a compiler crash on long arithmetic expressions. Flat sums of
  128 function calls now compile with the original evaluation order and
  checked overflow behavior. Deeply nested input still reports E0204.
- Motion CPU rendering has been tested on ARM64 Linux. Hardware Vulkan
  rendering on that platform remains unverified in this alpha.
- Added [compile-time type functions](docs/METAPROGRAMMING.md#pass-and-return-types).
  A function can compare types, use their layouts and return a type for a
  field, parameter, result or another type function.
- Added clickable HTTP and HTTPS links to `std.pdf`. Use `PdfPage.link`
  to associate a page rectangle with a URL.
- Added continuous PDF paths with `PdfPage.draw_polyline` and page-local
  stroke opacity with `PdfPage.set_stroke_alpha`. Fills retain their opacity.
- Added `KmsScreen.blit_argb_scaled` for clipped, scaled premultiplied
  ARGB8888 images with global opacity on Linux.
- Sped up cached builds by using the standard library's BLAKE3 implementation
  for artifact verification and reusing source digests during rebuilds.
  Reduced memory use when checking large syntax trees. Run
  [`make bench-development`](docs/DEVELOPMENT_WORKFLOWS.md#measure-development-workflows)
  to compare uncached builds, cache hits and edits.
- Added [agent skills, compiler pins and typed generators](docs/DEVELOPMENT_WORKFLOWS.md)
  for HTML, SQLite and PostgreSQL. All operate offline.
- Added [seven standalone MCP tools](tools/sweat-mcp/README.md#source-navigation-and-guarded-changes)
  for symbol lookup, references, rename previews, ASTs, impact, edits and skills.
  Set `SWEAT_MCP_READ_ONLY=1` for inspection sessions.
- Extended [reflection](docs/METAPROGRAMMING.md#inspect-declarations) to
  variants, methods, parameters and annotations. Added struct updates,
  `@dump`, `@embed_str` and `@embed_bytes`.
- Added independent Linux hot-reload handles that check function signatures
  and state layouts before accepting rebuilt code.
- Fixed working directory lookup on Linux ARM64, including MCP requests
  launched from a project directory.
- Expanded the SDK to 53 commands on all four hosts, including
  Motion on ARM64 Linux and 24 additional programs on macOS and Windows.
- Enabled all 49 standalone MCP tools on macOS and Windows. Use
  `sweat_tools` to check installed companions.
- Enabled native documentation tests and benchmark baselines on both desktops.
- Fixed global variable storage in Mach-O and PE builds. This corrects
  checksum and compression failures in PNG and Zstandard workloads.
- Fixed Windows startup for executables built with `--link-c`. The Windows
  compiler now commits arena memory as needed in 16 MiB increments.
- Added [SDK parity checks](docs/RELEASE.md#verify-the-sdks) for release candidates.
- Added [compile-time field queries, type queries, field iteration and static branches](docs/METAPROGRAMMING.md).
  Use `@compile_error` for a diagnostic with a custom message.
- Added concrete struct offsets and padding to `sweat inspect --json` and
  `sweat_inspect`. Use `sweat bindgen --check-layout` to generate layout assertions.
- Updated Sweat Motion to pack and check its 128-byte shader push constants
  using field reflection. Added regression tests for the seven shader layouts.

## Alpha 1.0 · 1.0.0 (2026-12-16)

This is the starting point for versioned Sweat releases. Pin `v1.0.0`
when sharing builds or reporting problems. Syntax, APIs, package formats
and generated code may change during the alpha.

### Platforms and tools

- Added native SDKs for macOS ARM64 and Windows x64 and full SDK bundles for
  both Linux architectures. [Choose a download](https://sweat.sh/downloads/).
- Included 42 tools in the standalone MCP server on Linux. Agents
  can discover installed commands, build for multiple targets in one call,
  run tests with explicit permission, package OCI images and inspect media.
  The desktop SDKs expose eight standalone tools and ten built-in queries.
- Added [differential testing](docs/DIFFERENTIAL.md) for Linux x86-64,
  Linux ARM64 and WebAssembly.
- Added opt-in JPEG orientation handling and a [vector search library](packages/vector-search/).

### Compiler and libraries

- Improved x86-64 code generation for [bounded recursive scans and
  interleaved integer updates](docs/PERFORMANCE.md#what-changed-on-x86-64).
- Added an AVX2 path for [three-component F64 updates](docs/FIXED_F64.md)
  and groups of four independent divisions.
- Reduced frontend work and memory use for small projects.
- Fixed SHA-256 on x86-64 CPUs with SHA extensions when the stack holds
  the round constants at an address without 16-byte alignment.
- Improved fixed-array access, checked loops, recursive procedures and
  [floating-point vectorization](docs/LOOP_SIMD.md) on x86-64.
  [Fixed-size F64 loops](docs/FIXED_F64.md) can use pairs of packed doubles.
- Added an AVX2 path for `dot_f32` and adaptive inverted lists for
  [large cosine indexes](packages/vector-search/). Measure recall on your
  own data before choosing a search width.
- Accelerated gzip decoding and validation of already compact JSON arrays
  in `sjq -c .`. Inputs that need reformatting use the full parser.
- Added [approximate cosine search](packages/vector-search/) with an in-memory
  HNSW graph, reusable query buffers and a recall benchmark against exact results.
- Added bounds-checked `std.math.dot_f32` with SIMD on x86-64 and a portable fallback.
- Fixed incorrect ARM64 results when a loop updates an F32 accumulator in a register
  using compound assignment. Rebuild affected programs with this compiler.
- Added [optional proofs](docs/CHECKED_MATH.md) for checked arithmetic and
  selected constant divisors in the x86-64 backend.

### Language, runtime and distribution

- The self-hosted compiler builds offline on Linux x86-64 from a pinned Sweat seed.
- The public release includes the compiler source, tests, developer tools,
  editor integrations and applications under the MIT license. Unicode data
  in the standard library carries the accompanying Unicode license.
- Build `spack` from source for Dockerfile-to-OCI image builds on Linux.
  `smotion` renders Motion compositions using Vulkan and FFmpeg.
- Emit ARM64 Mach-O objects for iOS devices and Apple silicon simulators
  on Linux. Linking and signing require the matching Apple SDK and Xcode.
- `sweat test --simulate` runs deterministic model tests, shrinks failures and
  replays exact-action tokens shared with Tear 0.3.1.
- Linux x86-64 adds `sweat security`, opt-in `--hardened` stack checks and
  `--valgrind` builds with allocation and synchronization annotations.
- Fixed arrays support direct iteration. `std.collections` and `std.strings`
  add queues, heaps, sorted lookups and text cursors.
- Bounded reads reject oversize input with error 27. A zero limit accepts
  only empty payloads. File and process APIs reject embedded NULs.
- Copied thread handles share one join result. Task pools support timed
  idle waits and checked shutdown. A worker waiting on its own pool now
  gets an explicit error instead of blocking indefinitely.
- Linux one-shot watches reject stale registrations and release replaced
  callbacks. Shutdown can interrupt a dispatch waiting for queue capacity.
- Service supervisors support a shared payload budget and job deadlines.
- HTTP servers poll for shutdown between reads and limit each accept batch.
  When the work queues fill, the server closes the excess connection.
- Linux x86-64 and experimental ARM64 archives include 26 offline packages
  and a reversible per-user installer. `make check-release` rehearses both
  installations and tests detached signatures using temporary keys.
- The source checkout builds 41 Linux command-line tools with `make cli-tools`.
  The new pipeline utilities cover text, files, processes, archives, HTTP
  downloads, hashes, YAML and CSV. See the [command index](apps/ROADMAP.md).
- Optimized x86-64 builds can use overflow flags for checked integer results
  with literal fallbacks and share a division across quotient and remainder.
- Added developer subcommands `sweat clean`, `sweat watch`, `sweat lint` (with
  `L2213`–`L2217` and `@allow`/`@warn` attributes), `sweat expand`, `sweat asm`,
  `sweat bloat`, `sweat doctor`, `sweat completions` (`bash`/`zsh`/`fish`),
  `sweat safety-audit`, `sweat api-check`, and package lifecycle commands
  `remove`, `update`, `fetch`/`install`, `tree`, `outdated`, and `vendor`.
- Added ANSI diagnostic colors (`--color`, `NO_COLOR`), SARIF 2.1.0 output
  (`--sarif`), expanded `sweat explain` to 75 diagnostic codes, and hardened
  `sweat fix` and workspace `-p`/`--package` filtering.
- Upgraded `sweat lsp` (stdlib/AST caching, UTF-16 positions, incremental sync,
  `workspace/symbol`, `typeDefinition`, `implementation`, `foldingRange`,
  `documentHighlight`, `callHierarchy`, `prepareRename`, rich hover docs,
  O(N) semantic tokens), unified MCP (`sweat-mcp` 17 tools + `sweat mcp`),
  `sweat fmt` (`--diff`, `--stdin`, intra-line formatting), `sweat doc` (HTML
  search index + `sweat test --doc` doctests), `sweat bench` (multi-sample stats
  and `--baseline` diffs), and `sweat repl` (raw-mode editing, history, `:doc`,
  `:time`, `:vars`).
- Upgraded `sweat test` with `-j N` parallel execution, `--timeout-ms`,
  `--format junit|tap`, `@ignore`/`@should_panic`, HTML/JSON coverage and
  `--coverage-min`, coverage-guided fuzzing, LSan leak detection & AArch64
  sanitizer/race/profiling/DWARF parity, `sweat profile --diff`/`--merge` + PGO
  inlining, and on-demand crash backtraces.
- Upgraded `sweat bindgen` (`-I`, `-D`, `#ifdef`/`#if`, `#pragma pack`, bitfields,
  multi-dim arrays, union accessors, `--target`), `sweat wl-scan` (`allow-null`,
  `///` docs, `--server`/`--both`), `sweat cas`/`wt`/`merge` (atomic flock save,
  `cas log`, `--write-conflicts`), `sweat-install` (`update`/`use`/`list`/`status`),
  `sweat-audit` (`--anchor-symbols`, `std.vulkan`), `sapi` (`--features`,
  expanded `inspect` coverage), and `sprof` (multi-command compare, Mann-Whitney U,
  95% CI, `--prepare`/`--cleanup`/`--discard-output`).
- Upgraded `editors/vscode/` (live config sync, `trace.server`, TextMate grammar,
  `sweat.json` schema, snippets, tasks/problemMatchers), expanded GDB pretty-printers
  (`Bytes`, `Result`, `Set`, `Deque`, `BinaryHeap`, `Tuple`, tagged enums with
  fixed DWARF payload offsets), added LLDB providers (`editors/lldb/sweat_lldb.py`),
  and added a Tree-sitter grammar (`editors/tree-sitter-sweat/`).
- Accelerated native CLI tools and stdlib codecs: AVX2/SSE2 `scmp` (3.34× faster,
  beating GNU `cmp`), CPUID-guarded x86-64 SHA-NI `std.pqc`/`ssha256sum` (21.3×
  faster, beating GNU `sha256sum`), prefix-cached flat-arena external `ssort`
  (3.98× faster under `-S1M`), cached-table `std.compress`/`sgzip` (2.20× faster
  encode) and `szstd` (2.84× faster encode, 1.83× smaller output, 1,080 MB/s decode),
  and buffered `star` (2.03× faster).
- Upgraded native CLI capabilities: `scurl`/`sget` (zero-libc TLS 1.3 HTTPS, IPv6
  dual-stack `-4`/`-6`, `--cacert`/`-k`, `-H`/`-X`/`-d`), `syq` (multi-doc YAML,
  `-s`, anchors/aliases/`<<:` merge keys, multiline flow, recursive-descent query
  AST), `sgrep` (`--json` NDJSON matching `rg --json` and `-r`/`--replace`), `sfd`
  (`[a-z]`/`[!a-z]` globs, ancestor/global/`.git/info/exclude` gitignores,
  `LS_COLORS`), `sdu` (`(dev, ino)` hardlink dedup reporting), `sjq` (F64 math,
  `%`, unary `-`, `std.math`, `and`/`or`/`not`/`elif`, `"\(...)"`, `sub`/`gsub`
  capture filters), and `sawk` (`>`/`>>`/`close`, full POSIX `printf`/`sprintf`).
- Expanded non-Linux backend parity (`macos-aarch64`, `windows-x64`, `uefi-x64`
  in `macho_pe.swt`) across const eval, tuples, `Option`/`Result`, `fails`/`?`/`else`,
  string interpolation, closures/captures, float/memory/atomic/`Buf` intrinsics,
  value-returning loops, operator overloads, and `E1401` on unknown `extern "C"`,
  verified by 126 parity tests and live EDK2 OVMF UEFI QEMU boot.
- Implemented general Wasm32 algebraic effect continuations in `codegen_wasm.swt`
  (recursive calls, multi-perform stages, generic specializations, arbitrary pure
  and effectful closures, concrete methods, `dyn Trait` dispatch, nested handlers,
  and dynamic shadow-stack `ref`/`inout`/`dyn` borrow rebasing with leak-free
  cleanup, verified by 184 backend tests).
- Shrunk the self-hosted compiler binary from 49 MiB to ~18 MiB (3.3× smaller
  `.text`) by encoding embedded stdlib sources as compact `.rodata` raw string
  blobs, eliminated O(N²) hot paths in `types.swt`/`lang_ext.swt`/`sema.swt`
  (4.29× faster compiler check, 3.28× faster compiler build, ~12–13 s 3-stage
  bootstrap), and fixed `sweat bloat --by-module` symbol demangling and sorting.
- Added CPUID/HWCAP-guarded hardware SIMD & crypto acceleration: x86-64 AVX2
  8-way BLAKE3 (1.99 GiB/s, 7.36×) + multi-threaded `sb3sum -j N`, 4-lane
  PCLMULQDQ IEEE CRC-32 (12.26 GiB/s, 7.46×) + SSE4.2 CRC-32C (11.78 GiB/s),
  pipelined 4-block AES-NI (AES-128/256) + Karatsuba PCLMULQDQ GHASH + 8-block
  AVX2 ChaCha20 (2.47 GiB/s), and AArch64 NEON + ARMv8 crypto (`AESE`/`AESMC`/
  `PMULL`/`SHA256H`/`CRC32X`/`CRC32CX`).
- Accelerated and expanded CLI utilities: `sdiff` (SIMD prefix/suffix trim,
  linear-space Myers O(ND), `-u`/`-U N`/`--unified`, beating GNU `diff`),
  `ssort` (parallel chunk sort/merge `--parallel=N`/`-j N`, `-n`/`-f`/`-t`/`-k`/
  `-o`, beating GNU `sort`), bounded-window streaming `sgzip`/`szstd` + `star`
  `-z`/`--gzip`/`--zstd`, `scurl`/`sget` (`--compressed`, HTTP/1.1 keep-alive
  reuse, `-I`/`-i`/`-fsSL`, RFC 9113/7541 HTTP/2 `--http2`/`--http2-prior-knowledge`),
  `std.regex` Unicode `(?i)`/`(?:...)` + lazy DFA, `sawk` shell pipe redirection
  (`|` / `getline` / `--safe`, scientific notation), and `sjq` filter parameters,
  `try`/`catch`/`?`/`error`, `while`/`until`/`limit`, `paths`/`getpath`/`setpath`/
  `delpaths`, `$ENV`/`env`, and `@sh`.
- Expanded optimizer and multi-target parity: x86-64 non-escaping closure
  inlining/devirtualization + local CSE + `[RBP+disp]` store-to-load peephole,
  AArch64 call-site inlining + `List`/`while` hoisting + magic-constant signed
  div/rem + checked-math flag folding, full non-Linux runtime parity (`Box`/`Weak`
  atomic RC, `List` HOFs, atomics, OS threads + `SyncMutex` on `macos-aarch64`,
  `windows-x64`, `uefi-x64`), and Wasm32 lifted continuation limits + SIMD128
  (`v128` memory intrinsics and loop vectorization).
- Deepened flagship zero-libc stdlib modules: `std.sqlite` (full JSON1 including
  `->`/`->>`, `json_each`/`json_tree` lateral joins, `json_group_array`/
  `json_group_object`, row-value comparisons & `IN`, `CREATE TABLE AS SELECT`,
  `ALTER TABLE RENAME COLUMN`, `UPDATE ... FROM` & `SET (a,b)=(SELECT ...)`,
  `GENERATED ALWAYS AS (...) STORED|VIRTUAL`, `ATTACH`/`DETACH`/`TEMP` +
  `PRAGMA database_list`, `group_concat(... ORDER BY ...)`, real SQLite 3 WAL
  mode + `PRAGMA wal_checkpoint` + torn-WAL crash recovery + bidirectional
  stock `sqlite3` interop + `PRAGMA cache_size` clock eviction), `std.quic`
  (IPv6 dual-stack transport, RFC 8446/9001 0-RTT session tickets/resumption
  with anti-replay & 1-RTT fallback, uni-streams/`RESET_STREAM`/`STOP_SENDING`,
  and RFC 9114/9204 HTTP/3 + QPACK), and `std.vulkan` (Wayland/X11/XCB WSI
  surfaces, separate graphics+present queues, `Sampler`/combined-image-sampler
  descriptors, and depth attachments).
- Upgraded incremental compilation (`sweat-baseline-v5`) with per-item body
  digests, interface-hash caching, demand-checked stdlib, workspace dependent-crate
  skipping (4.15× faster on body-only library edits), and fixed `L2204`
  (`missing_docs`) doc-comment span detection.
