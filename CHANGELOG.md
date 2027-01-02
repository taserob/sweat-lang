# Changelog

## Alpha 1.3 · 1.3.3

### Highlights

- **CompilerBench #1 on Neoverse-N2**: host-native AArch64 (`--opt-size`, **`4.68 MiB`**) with SWNP v8 demand-sliced Zstd stdlib archive, parallel `--no-opt` AArch64 codegen, page-0 startup layout, and fixup-aware FP DAG scheduling (`0 FMA`, `0 SHA-NI`, `0 .data`, `0 RWX`), while keeping exact **840 B (x86-64)** / **792 B (AArch64)** `examples/hello --release --strip` and full pinned `v1.0.0` seed self-hosting (`stage2 == stage3`).

### Host-Native Compiler & Incremental Dev-Loop

- **SWNP v8 compact stdlib archive**: Zstandard-compressed stdlib pack (`~725 KiB` packed `core_pack.bin`) with demand-sliced loading, lazy stdlib body lexing (eager on unindexed modules so cross-module references like `std.tls -> std.pqc` always resolve), and `--opt-size` on `build/sweat-native-aarch64`.
- **Faster incremental `build` / `test`**: deterministic 4-worker parallel `--no-opt` AArch64 codegen (`J1 == J4` byte-identical), frontend/sema/cache speedups, fast parser leaf dispatch (preserving `each` reductions), and compact base-32 intrinsic registration table (`types.swt` + `tools/agent-dict`).

### AArch64 Peak Codegen, Startup & Standard Library

- **AArch64 codegen & fixes**: fixup-aware FP DAG scheduling (`nbody`), matrix B-packing reuse, shared `--opt-size` prologue/epilogue & memcpy helpers, startup `.text` page-0 layout (`_start` / `main`), and `for v in List[F64]` FP regalloc fix (`34/34` `test_a64_fp_eval.py`).
- **Standard library**: branchless `csel` `Map` / `ShortWordCounter` updates, 10-bit 3-symbol Huffman super-table + pair encoder, `md_inline_raw` SWAR, zero-`mmap` `stdin_lines()` (`cap: 1024usize`), `KARATSUBA_THRESHOLD = 48` in `std.bigint`, and `std.regex` `anchored_bolm` packed into `pf_kind` high bit (100% `Regex` struct compatibility vs `1.3.1`/`1.3.2`).
- **Pinned `v1.0.0` seed compatibility**: cleared all 309+12 seed errors across 11 compiler files (`wrapping_*` helpers, parenthesized trailing `&&`/`||`, `E0220`/`E0206`/`E1040` fixes, `mem_getenv` in `cache_io.swt`).

## Alpha 1.3 · 1.3.2

### Highlights

- **Expanded standard library & zero-allocation APIs**: **80** `std.*` modules (`8,399` symbols, `+std.bigint`, `+std.csv`), **43** offline packages, **71** cross-platform SDK commands, **69** standalone `sweat-mcp` tools + 5 resources, and **121** diagnostics — keeping compiler hot `LOAD0 = 0x1dc8dc`, `dev L2_cold = 0 KiB`, `0 .data`, `0 RWX`, `0 FMA`, `0 SHA-NI`, and exact **840 B (x86-64)** / **792 B (AArch64)** `examples/hello --release --strip`.
- **New stdlib modules & APIs**:
  - `std.bigint`: arbitrary-precision `@forbid(unsafe)` `BigInt` (base-10⁹ limbs, deferred `U64` carry accumulation, Karatsuba multiplication, Knuth Algorithm D `div_rem`, `pow_u32`, `gcd`, `bit_len`, `O(N)` decimal parsing/formatting, full arithmetic/ordering/hash traits).
  - `std.csv`: RFC 4180 streaming `CsvReader` (`begin_row`, `skip_row`, `next_field_view`, `next_field_into`, `next_row`, `for_each_row`) and writer (`format_field`, `write_field`, `write_row`, `encode_csv`, CRLF variants).
  - Zero-allocation `std.pqc.sha256_into` / `sha256_32_in_place` (runtime `HWCAP_SHA2` dispatch on AArch64, `0` SHA-NI on x86-64), zero-allocation `std.json.JsonCursor` + `@derive(Json)` `from_json`, and single-probe `Map.update`.

### AArch64 & x86-64 Peak Codegen & Dev-Loop

- **Compute & crypto codegen**: `dot4` NEON `2D` / SSE2 (`0` FMA), `BinaryHeap` string folding & scaled loads, `sieve` NEON `BIT` strided fill, `.rodata` jump tables, pipelined AArch64 SHA-256, baseline NEON 4-way BLAKE3, and cold incremental dev-loop speedups.

### Opt-In `--strip-syms` & Official Self-Hosting Host-Native Tarballs

- **Opt-in `--strip-syms`**: strips `.symtab` / `.strtab` from Linux ELF64 executables on demand while keeping default `--strip` and exact `840 B` (x86-64) / `792 B` (AArch64) `examples/hello` unchanged.
- **Additive host-native tarballs (`make release-native`)**: deterministic self-hosting `sweat-1.3.2-linux-{x86_64,aarch64}-native.tar.gz` (`6.35 MiB` AArch64, `10.07 MiB` x86-64) with SWNP mmap disk cache, ambient-IO live-ELF test cache, and strict pure-stdlib allowlists — while keeping full `bin/sweat` and the 71-tool SDK completely intact.

## Alpha 1.3 · 1.3.1

### Highlights & Benchmarks

- **Deep compiler & runtime optimization rounds (100% `#1` `hbench` sweep)** across execution speed, memory, binary size, and compile speed with zero LLVM, zero libc, zero FMA, and zero SHA-NI — keeping compiler hot `LOAD0 = 0x1db69c`, `dev L2_cold = 0 KiB`, and `examples/hello --release --strip` at exact **840 B (x86-64)** / **792 B (AArch64)** (`0 PT_INTERP`, `0 RWX`, NX `PT_GNU_STACK`).
- **Expanded ecosystem**: **78** stdlib modules (`8,293` symbols), **43** offline packages (`+sweat-train`), **71** cross-platform SDK commands, **69** standalone `sweat-mcp` tools + 5 resources, and **121** diagnostics.

### CompilerBench-Driven Universal Improvements

- **Standard library (`std.collections`, `std.regex`)**: tombstone-free intrusive hash-chain `LruCache` (**4.5×** faster) and guaranteed `O(N)` full-ASCII DFA + cut-vertex SIMD + zero-copy `find_span` / `find_span_at` / `find_all_spans` in `std.regex` (**15.7×** faster, preserving UTF-8 high-byte class soundness).
- **Sound incremental dev-loop (`build` / `test`)**: verified in-place ELF relinker and snapshot cache (**6.5×** faster dev loop) with SWLN/DWARF parity, flag-keyed invalidation, ambient-IO live-test tracking, and strict pure-stdlib callee allowlisting.
- **Compiler & embedded stdlib compaction**: zstd-19 Base122 compressed embedded stdlib pack (**-7.4 MiB** x86-64 / **-8.9 MiB** AArch64) with hardened unpacker caching, plus AArch64 compact delta-ULEB128 `SWLN` backtrace tables (**-2.69 MiB** on AArch64).
- **x86-64 & AArch64 compute peak codegen & soundness**: hot-loop codegen, optimizer, and register-allocation improvements (`nbody`, `parse`, `shapes`, `sieve`, `bigint`; `MAX_SROA=96`, 12-XMM and leaf `RSI`/`RDI` allocation, single-callsite inline, bounded/DFS BCE, pure-baseline SSE2/AVX2 parity, zero FMA) and magic-division `local_borrow` / `inl_rax_chain` / `loop_body_used_regs` soundness fixes.

### Native AI Training (`packages/sweat-train`)

- **New preview package `packages/sweat-train` + `examples/sweat-train-demo`**: zero-Python, zero-libc, 100% `@forbid(unsafe)` LLM pretraining, LoRA/DoRA/QLoRA fine-tuning, DPO/IPO/ORPO/GRPO (+ RLVR) alignment, FlashAttention-2, arena autograd tape with gradcheck, mixed precision (BF16/F16), pure-Sweat SPIR-V 1.3 / Vulkan 1.3 GPU training kernels (`GpuTrainEngine`), BPE/Unigram tokenizers, paged `TokenShard`/`DataLoader`, SFT masking/packing, CPU data-parallel + TCP Ring-AllReduce, and atomic SafeTensors/GGUF v3 resumable checkpoints (with `packages/tensor` BF16, permute, and GGUF array upgrades).

### Security, Runtime & Ergonomics

- **PQC, TLS 1.3 & sandboxing**: zero-C FIPS 203 `ML-KEM-768` (`0x11ec`), RFC 8446 TLS 1.3 HelloRetryRequest (HRR), `net-async`/QUIC/HTTP3/Zeroize/CT hardening, compiler capability sandbox & `sgit`/`sreq`/`sweat-mcp` confinement hardening, `--release` `emit_dwarf=false`, `io_uring` `PBUF_RING`/`MRECV`/`MACCEPT` scaling & THP-proof allocator `MADV_DONTNEED`, and ergonomics upgrades (formatter, tuple `Ord`, `Map.update`/`sort_by_key`, `Lines`).

## Alpha 1.3 · 1.3.0

### Highlights & Benchmarks

- **2.07× `hbench` speedup (`3.099×` → `1.494×` vs `gcc -O3`, 20/20 exact parity)** with zero LLVM and zero libc: ST `1.506×`, MT `1.458×` (`3.32×` faster MT), outright wins over `gcc -O3` on `08_binary_trees` (`0.94×`), `03_matmul` (`0.96×`), and `17_mt_matmul` (`0.97×`), all-20 RSS geomean **`0.763×` C**, and `20_mt_binary_trees` peak RSS cut `3.0×` (`164.0 MiB` → **`55.2 MiB`**, beating C).
- **Language Index Edition 17**: beats Metal across all 4 groups, CLI/Matched v1 (`Time`, `Memory`, `Kernels`), and Startup, with `6/6` Checks at `100` (`--human` and `--json`), `clean` RSS cut to `~1.1 MiB` (`4.3 MiB` full project check), and `suite96_repo` compact 3-LOAD PIE (`0x1000 | 0x1000 | 0x1ef9`).
- **Expanded ecosystem**: **78** stdlib modules (`8,087` symbols), **42** offline packages, **71** cross-platform SDK commands (`+sreq`), **69** standalone `sweat-mcp` tools + 5 resources, and **115** diagnostics — while keeping `examples/hello --release --strip` at exact **840 B (x86-64)** / **792 B (AArch64)** (`0 PT_INTERP`, `0 RWX`, NX `PT_GNU_STACK`, `0 .note.stapsdt`).

### Language, Type System & Metaprogramming

- **Linear & affine types (`linear struct` / `linear enum`)**: compile-time single-consumption enforcement (`E1051`/`E1052`), including `while`/`loop` `break`/`continue` escape checks and non-consuming borrow formatting for `Drop`/`linear` resources; `SecretBytes` & `Secret[T]` in `std.pqc`/`std.crypto` require explicit `.wipe()` / `.expose_and_wipe(...)` and forbid `Debug`/`Json`/`Eq`/raw formatting.
- **Ergonomic error handling & refinements**: `errdefer` (LIFO cleanup strictly on `fail`/`?`/nested `try-catch`, `E0652` forbids `fail` inside `errdefer`), target-typed `.Variant` / `.Variant(args...)` shorthand inference (including unique match across `fails { E1, E2 }` error sets), and nominal refinement types (`type Name = Base where pred` with `.check()`, `.new()`, `.value()`, contract verification, and `@derive`/`@deriver` forwarding).
- **Declarative DI & effect safety**: `provide { L1, L2, ... } { body }` multi-layer scoped dependency injection (LIFO teardown, composing `std.caps`, `std.alloc`, and inline `with Effect { ... }`) and `shareable effect E` enforcement across `spawn` (`E1203`), `all(pool)` (`E0661`), and `par for` (`E0661`).
- **Tagged template literals, wrapping arithmetic & pure-Sweat derivers**: contextual `sql"..."` (`packages/sql` `SqlQuery.from_template`), `html"..."` (`std.safe.SafeHtml` XSS-safe escaping), and `<tag>"..."` (`<tag>_template(parts, args)`) with full effect/access/`@forbid(unsafe)`/`@realtime` checking; per-function `@overflow(wrap)` / `@overflow(trap)`; built-in `@derive(SoA, Cli, SqlRow, Abi)` (`c_header()` + `wgsl_struct()`) and user-defined pure-Sweat `@deriver(comptime_fn)` (`E1302`-bounded, visible in `sweat expand`); list/map comprehensions and `is` pattern predicates.

### Security, Sandboxing, C-ABI & Runtime Diagnostics

- **Static manifest-enforced dependency capabilities (`E2350`–`E2354`)**: `caps`, `test_caps`, `allow_unsafe`, `allow_ffi`, exact `ffi_symbols` allowlists, transitive `via` `grants`, and SHA-256-verified `native_archives` (symlink/FIFO/TOCTOU-safe `O_NOFOLLOW | O_NONBLOCK`, duplicate-JSON-key rejection) across `sweat.json` & `sweat.scfg` in `check`/`build`/`test`/`run`/`lint`/`--workspace`.
- **C11 ABI header & pure-Sweat static libraries**: `--emit-header <out.h>` (C11/C++17 keyword sanitization, topological `@repr(C)`/`@align(N)`/`_Static_assert` checks, symlink/FIFO/clobber protection), pure-Sweat zero-external-`ar` `--staticlib` deterministic Unix archives, and `--rt-prefix <pfx>` ELF64 `ET_REL` runtime symbol prefixing for multi-library linking.
- **Zero-dependency `GuardAllocator` & opt-in runtime Lockdep**: `std.alloc.GuardAllocator` (`GuardMode.overflow`/`underflow`, `PROT_NONE` guard pages + 64-slot UAF quarantine ring, `with_guard_alloc` DI handler) and `SWEAT_RT_LOCKDEP=1|strict` cycle detector (`RtMutex`, `RwLock`, per-fiber `AsyncRwLock`, zero-syscall fast path when unset).
- **Zero-overhead ELF USDT probes, tracing & telemetry**: `std.trace` (W3C `traceparent`, spans, Perfetto/JSONL, `.note.stapsdt` USDT probes when enabled, zero bytes when unused) and `std.telemetry` (counters/histograms, Prometheus, cardinality caps, OTLP/JSON).

### Compiler, Optimizer, Prover & Tooling

- **General x86-64 codegen & allocator optimizations**: non-async closure `XMM8..15`/`R8`/`R9` unlock, borrow-in-place `match` on `ref`/`Box.get()`, lean `Box` (`_SW_alloc_raw`, unused `Weak` RC elision, 24 B slab, niche-packed enum `Box`), MT TLS slab cache (`TLS_CACHE_CAP` 2048, `rt.need_thread`-gated), offset-indexed BCE, inline CoW fast-path & loop CoW hoisting, AVX2/SSE2 AXPY, 4-byte LE/BE load fusion, cross-inline SROA & `alias_ref` GPR promotion, `while p.pos < n` field register promotion, ARX `rotr(v^x,K)`/`xorshift`, dead stack-array zero-init elision, 8B-XOR `bsf64` byte match, fast `_SW_list_extend`, and multi-arm dispatch inline guard preserving frameless call-table dispatch.
- **Relational DBM prover & proof scorecard**: difference-bound graph (DBM) relational verification (`--verify-traps`, `--verify-contracts`, `api-check --contracts`), loop-header induction refinement, explicit `skipped_fns` bounds, and PGO-weighted `hot_open_traps` ranking; fixed `int_magnitude` `SIGN_ONLY` upper-bound leak on signed ranges near `Int.max`.
- **Compiler speed/RSS diet**: 4-LOAD `.text` / `.rodata` / `.text.cold` / `.bss` split with `0` `.data` bytes, hot `.text <= 0x212000`, and `cold_tail == 0` across all Wave 4–8B `@cold` helpers.
- **Developer & profiling tools**: `sweat profile --against` (paired rival benchmarking), `--folded` flamegraphs, `--heap-live`, `--hw` PMU counters, `sweat fuzz`, performance/dead-code lints (`L2401`–`L2403`, `--dead`), and new `sreq` HTTP/API client SDK binary.

### Standard Library & Offline Packages (`65 → 78` Modules, `33 → 42` Packages)

- **New stdlib modules**: `std.runtime` (M:N multi-core work-stealing async fibers + deterministic scheduler), `std.par` (`par_map`/`par_sort`/parallel reductions with compile-time `E1205` `Send` safety), `std.crypto` (composable Crypto DI with opt-in AWS-LC / OpenSSL providers, fail-closed defaults, Wycheproof/x509-limbo/BoGo/Welch-t conformance), `std.scfg`, `std.web` (with auto-instrumentation), `std.video`, `std.safe` (`SafeHtml`/`SafePath`), `std.resilience`, `std.gen`, `std.trace`, `std.telemetry`, and `std.migrate`.
- **New & upgraded offline packages (42 total)**: added `audio-dsp`, `kv` (BLAKE3 WAL + LSM-tree), `mcp` (JSON-RPC 2.0 stdio/HTTP/SSE + OAuth 2.1 PKCE), `net-async` (async TLS 1.3/HTTP2/DNS/RPC), `physics` (2D/3D SIMD rigid-body + ECS), `sql` (typed `Db` effect + SQLite/Postgres/`MockDb`), `sweat-web` (v2 SSR, VDOM-free `slots` WASM islands, HMR, SSG, WinterCG Edge), `tensor` (quantized Q8_0/Q4_0, Safetensors/GGUF, Transformer inference), and `window`; upgraded `simulation` v2 (Tarjan SCC liveness lassos, symmetry reduction, WGL linearizability shrinking, interactive zero-CDN HTML explorers) and `sweat-gpu` (pure-Sweat SPIR-V 1.3 compute compiler & `ComputeGraph`).

## Alpha 1.2 · 1.2.9

### Language & Standard Library

- **Explicit allocators (`std.alloc`) and composable effect-based dependency injection**:
  added zero-libc, `@forbid(unsafe)`-safe `std.alloc` with `Layout`, `AllocError`,
  opaque `AllocBlock`, `trait Allocator`, five concrete allocators (`SystemAllocator`,
  `BumpAllocator`/`ArenaAllocator`, `FixedBufferAllocator` + `@realtime`
  `StackBufferAllocator[B]`, `TrackingAllocator`/`AllocTracker`, and
  `FailingAllocator`/`AllocFault`), allocator-backed containers (`AllocBytes`,
  `AllocList[T]`/`AllocVec[T]`, `AllocBox[T]`), and `pub effect Alloc`. Upgraded all
  21 `std.caps` `with_*` handlers and `std.alloc` handlers to row-polymorphic
  `[T, effect E]` (plus `Ask[T]`, `State[T]`, and `provide_*` helpers), backed by
  effect-row subtraction in the type checker so arbitrary dependencies and allocators
  compose cleanly by nesting. See [docs/ALLOCATORS_AND_DI.md](docs/ALLOCATORS_AND_DI.md).
- Added Wave-1 and Wave-2 general dispatch stream constructs (`stream`, `diff`, `peaks`,
  `mins`, `ratio`, `replace`, `memo`, `fill`, `fold`, `grid`, `balance`, `argmin lex`,
  tight operator sections, and `Int.zigzag()`), with canonical formatter support and
  zero Lark Earley grammar ambiguities (`SPEC.md` §8 == `docs/grammar.lark`).
- Added default-on `L2224` (`const_bounds`) lint for statically out-of-bounds fixed-array
  indices (`@allow`/`@warn`/`@deny(const_bounds)`), raised bounded-domain exhaustive
  contract verification from `512` to `65,536` pairs with reused concrete evaluation
  buffers, and included the unresolved identifier in JSON-mode `E0401` fallback
  diagnostics.

### Compiler and runtime

- Demand-sliced embedded `std.core`/`std.io`/`std.env` loading, cold front-end
  separation, and right-sized interner/arena defaults cut single-file build latency
  by 2–6× (`examples/hello` under 1 ms) and peak compiler RSS by ~50%.
- Compact multi-island folded-`.rodata` static PIE layout with per-island MRV loop
  alignment and dead pre-link NOP stripping minimizes both `execve` faults and
  resident memory while keeping `0 PT_INTERP`, `0 RWX`, NX `PT_GNU_STACK`, and
  840 B (x86-64) / 792 B (AArch64) stripped `examples/hello`.
- Fused `arg_view` + `parse_int`, branchless `0..99` fast path in `StackBufWriter`,
  stack-frame narrowing (eliminating 2 KiB stack arrays on hot paths), and general
  x86-64 SIMD/algorithmic loop lowerings.

- Share lookahead between the parser and formatter for short declarations
  and updates. When wrapping a long expression, keep matching delimiters
  together and preserve spaces that change how the next token is parsed.
- Keep runtime checks when a branch, a short-circuit expression, a narrowing
  cast or a loop step can invalidate an index bound. An access skipped by
  `continue` cannot prove that every iteration checked the index. Wasm
  compound assignments read the destination after evaluating the right
  side, including when that evaluation updates the destination.
- On x86-64, reuse a division's quotient and remainder, batch bounded modular
  recurrences and carry a preceding array element in a register. The compiler
  keeps the original checked path when it cannot prove the shortcut safe.
- Speed up byte counts, running sums and modular folds. A partial vector
  can reuse bytes already inside the view; a mask excludes duplicate lanes.
  Skip redundant zero stores to fresh fixed arrays while retaining the first
  failing bounds check and its source location.
- Share packed decimal conversion between integer formatting and
  `StackBufWriter`. Wide values and short reservations use scratch space;
  an unsuccessful reservation leaves the destination unchanged.

### Parser and formatter

- Allow single assignments to `min` and `max` after `divides`, `and`, `or`
  and `to`, as in `if 2 divides n max=n`. Keep the space in `if not c max = 4`
  so formatting preserves the distinction from a `max=` update.
- Recognize assignments and updates to a variable named `by` as the body
  of a `for` or counter `while`. A step such as `by [2][0]` or `by --n`
  still belongs to the loop header. Preserve `--` in macro templates and
  arguments that expand to short functions.
- In a short function, `x.0-- x.0` now decrements the tuple field before
  reading it. `x.0--x.0` and `x.0- -x.0` remain arithmetic. Require `;`
  before a following `-`, `(` or `[` after a postfix update.
- `sweat expand` keeps subtraction, postfix updates, `min=` and `max=`
  distinct when printing macro-generated functions. Recompiling the
  expansion preserves the original statement boundaries.
- Format parallel assignments in loop bodies consistently, including
  `steps` and loops with shared bounds. Keep reduction colons tight inside
  subscripts and preserve the boundary between an open range and its body.
  Diagnose an empty `:` body at the colon (`E0200`).
- Preserve the spaces that distinguish `and [true][0]` from an indexed
  name and `# "abc"` from a raw string delimiter.
- Keep `?` and `:` on one logical line and preserve line breaks inside
  macro calls, including calls before the declaration with or without `!`.
  The surrounding argument list can still wrap at a narrow width.

### Type checking

- Keep the original arithmetic width when inferring a generic argument
  that contains an `as` cast or an implicit widening. A local function
  named `to_u16` no longer intercepts a compiler-generated conversion.
- Preserve checked overflow and shift errors in generic calls, including
  calls that borrow an array after inferring its element type.
- When a `ref` parameter borrows `x as U8`, save the value even if `x`
  already has type `U8`. Later arguments and the callee can change `x`
  without changing the cast result. Reject identity casts on nonnumeric
  types (`E0602`).
- Preserve the `Never` type of a diverging call inside a numeric cast so
  unoptimized WebAssembly validates and traps at the call.
- Check every `break` that targets a loop, including a `break` inside
  another break's operand. Reject mixed bare and value exits (`E0904`)
  and incompatible result types (`E0601`). Infer missing `Result` payloads
  across nested exits.
- Report oversized arrays, tuples, `Option` and `Result` values at the
  type or expression that exceeds the layout limit (`E0601`). Keep
  separate diagnostics for independently oversized fields.
- Resolve struct and enum fields in the declaring module even when an
  imported alias needs the layout first. A same-named type or constant
  in the importer can no longer change field widths or offsets.
- Allow a boxed payload or callback parameter to use the enclosing
  type's size, alignment or field offsets in its array lengths. Check
  the complete payload type, including trait bounds and ownership,
  before code generation. By-value layout cycles still report `E0601`.
- Infer the payload of `std.thread`'s `SyncMutex` and `SyncChannel`
  through renamed imports, qualified paths and `@type_of` queries.
- Share completed layouts across repeated fields and diagnose excessive
  specialization of branching recursive types (`E0601`).
- Preserve the caller's type arguments, field selectors and `@type_of`
  operands when a generic method first needs an array length. Respect
  short-circuit evaluation in type functions and distinguish types of
  equal size when choosing a method or a field type.
- Report a failing array count at its source once when a type pack
  expands the same expression repeatedly. A failed count no longer
  causes a misleading aggregate size error.
- Use tuple element types and offsets in `@layout_hash` and hot reload
  signatures. Rebuild both the host and the module if their shared layouts
  contain tuples. Report `E1302` if expanding a layout exceeds the step limit.
- Keep `Option` and `Result` payload types separate from user declarations
  when checking traits, looking up methods, and deriving drop behavior.
  This fixes compiler crashes on large generic types and prevents
  `@attributes` from returning tags from unrelated declarations.

### Code generation

- Report the actual alignment of split `.text.p*` and `.text.cold` sections
  in ELF executables. Code addresses and load segments are unchanged.
- A `break` or `continue` in a nested loop's condition, bounds or step now
  reaches the enclosing loop body on x86-64, AArch64 and WebAssembly. Keep
  early returns in those expressions and in the value of a `break` when
  inlining a function.
- Preserve checked overflow when a loop header changes an accumulator or
  a later operand changes a saved bound. Keep array initialization on
  x86-64 when a nested step reads an element before its first store.
- Keep values used by `defer` available until scope exit on x86-64 and
  AArch64, including in long cleanup blocks. An indexed access in `defer`
  can no longer send the register allocator through unrelated syntax nodes.
- On WebAssembly, keep writes made by inline arguments, short-circuit
  conditions and failed `match` guards. Keep range facts local to the
  branch that proved them, including `if let` and long `else if` chains.
- Preserve left-to-right evaluation on WebAssembly when a left operand
  changes a variable read by the right operand. Retain overflow, shift,
  division and bounds checks when earlier writes invalidate a proof.
- WebAssembly now reads a compound assignment's destination after the
  right-hand side changes it, even when the variable stays in a Wasm
  local. Arithmetic update chains still use the initial value.
- Trap on signed multiplication below `Int.min` in optimized WebAssembly.
  For example, `x * 3` and `x *= 3` now trap when `x` is
  `-3074457345618258603`, just as they do in unoptimized builds.
- WebAssembly effect handlers can suspend in a range's lower bound, upper
  bound or step. Each resume reuses the operands already evaluated and
  preserves the stride across suspensions in the loop body.
- Stop emitting WebAssembly `else if` arms after a constant-true condition.
  An unreachable call no longer requires a function removed by the compiler.
- Evaluate the operand of `[value; count]` once even when `count` is zero
  or the element takes no space. Preserve side effects, traps and early exits
  on x86-64, AArch64 and WebAssembly.
- Evaluate `break expr` before cleanup even when the loop result is unused
  or occupies zero bytes. Keep overflow checks when `expr` changes a local.

### Compile-time evaluation

- Evaluate indices once, in order, before an assignment's right-hand side.
  Recheck saved indices against the current arrays and lists, including
  nested fields, when an operand replaces or resizes a collection.
- Keep by-value arguments, temporary sequences, enum payloads and `match`
  subjects independent of later writes. Resolve `ref` and `inout` arguments
  after all arguments have run and preserve `inout` changes across returns.
- Match `while let` patterns on every iteration and limit their bindings to
  the body. Handle `Option` and `Result` constructors and shorthand patterns
  in `if let` and `while let`, including constants declared before a function.
- Fold repeated arrays, list literals, `List.from` and byte strings. Keep
  nested copies independent and count their elements against the evaluation
  budget. Preserve computed array lengths in empty collections and variants.
- Use the same integer widths as runtime arithmetic in typed aggregates,
  comparisons, casts and inferred arrays. Recover missing payload types from
  sibling arms without executing those arms. Evaluate named enum fields in
  source order and store them in declaration order.
- A `return` inside a `comptime` expression now exits that expression,
  including when nested inside a second compile-time evaluation.
- Resolve constants used in array lengths in the declaring module. Keep
  preceding parameter types, generic arguments, effect rows and field
  selections in nested `@type_of` queries.
- Preserve the caller's field selector when another `comptime for` loop
  first needs a deferred array length. A same-named type in the module
  no longer supplies the size of an unresolved generic parameter.
- Compute a projected type without running its operand or requiring an
  unrelated array length. Diagnose circular dependencies and excessive
  nesting at the source, including dependencies through signatures.
- Apply a preceding row's element type to every entry in a later array
  literal, even when a type function supplies the row type.
- Preserve the arithmetic width of an inferred array when joining it
  with a nested `break` or a later `return`. A shift or addition in the
  array now gives the same value or error during folding and at runtime.
- Keep integer widths through long sums, differences, type aliases and
  `@field_type` queries. Report `E1302` if compile-time type inference
  exhausts its work limit before it can determine an operand's width.

### Test runner

- `sweat test --race` now reports the same outcomes in human, JSON, TAP
  and JUnit summaries. It respects ignored tests, per-test deadlines and
  `--fail-fast`. Output printed by a test cannot add results or move a
  race report to the wrong test.
- Race checks also run when the calling process has closed standard
  input, output or error.

## Alpha 1.2 · 1.2.8

### Language

- A [`dispatch` declaration](README.md#one-input-several-operations) groups
  operations with the same inputs. Arms can share initial values, iteration
  windows, named ranges and checked views. A view reads its operands at each
  use, so a guard can protect a neighboring element. A panic identifies the
  dispatch and the source line in the selected arm.
- [Reductions and searches](SPEC.md#124-reductions-searches-and-quantifiers)
  now include `find`, `bisect`, `steps`, `streak`, `chain`, `min`, `product`,
  `argmin` and `argmax`. `before` and `after` visit ordered pairs. `exclusive
  sum` uses the prefix before the current item. `over` and `mod` apply after
  each checked update.
- Iterate over bits, decimal digits and successive quotients. `pack` folds
  terms with a saved multiplier. `Int.square()` evaluates its receiver once.
  `flag` yields an integer from a predicate in a short body. `divides` and
  `while x /= d exactly` test and remove factors. Guard zero before repeated
  division: zero stays divisible.
- Counter `while` loops keep a live test and check the final increment.
  Arithmetic update chains evaluate operands in order and store once, even
  for an indexed destination.

### Compiler and runtime

- `std.env.var_view` borrows a startup environment value without a copy.
  Finish reading before calling `take_and_scrub`. `ArgView.read_until`
  consumes the next field and its delimiter without allocating.
- Fix a wrong result in optimized inclusive prefix scans and run pending
  cleanups on optimized conditional `continue` paths. Preserve panic locations
  when cold code moves across modules.
- [Explicit parallel loops](docs/PAR_FOR.md) on Linux x86-64 size the work
  using the calling thread's available CPUs and the cost of the loop body.
  Small ranges stay on the caller. A failed thread launch runs its chunk
  synchronously. Ordinary `for` loops remain serial.
- Improve checked byte comparisons, prefix scans, modular arithmetic,
  integer output and argument handling on x86-64. Keep scalar fallbacks
  for unproven bounds and unsupported CPU features. The Linux linker can
  pack whole functions into fewer executable pages.
- Reuse ownership and generic specialization information during checking.
  Incremental checks track imports by body. Fix mixed-type calls to short
  functions and allow a successful `Result` or `Option` payload as a direct
  argument to a synchronous `dyn Trait` call. See the
  [compatibility notes and measurements](docs/BLOOD_COMPARISON.md).

### SDK and verification

- Refresh the formatter, editor support, grammar and offline agent references.
  [Release API checks](docs/RELEASE.md#comparing-public-interfaces) compare
  with the preceding published stable version, independently of the seed.
- The [Windows download](docs/DESKTOP.md#windows-x64) includes timestamped
  Authenticode signatures from the self-signed Sweat certificate. The original
  ZIP remains available for reproducible builds. The signed all-files manifest
  covers both ZIPs and the individual signature bundle.

## Alpha 1.2 · 1.2.7

[Start a project](README.md#quick-start) or [connect a coding agent](https://sweat.sh/docs/#guide/agents).

### Faster ARM64 SQLite builds

- ARM64 code generation switches to wide branches as soon as the image
  reaches the 1 MiB layout limit. Large builds skip the rest of the first
  pass, and `--progress` counts continue without repeating.
- SQLite-only builds load the XXH64 checksum used for committed revisions
  without parsing the compression codecs or scanning for their global tables.
  Programs that also use compression still get the complete module.

### Pairing, relay transport, SQLite and Windows

- `std.pqc.cpace255_map` maps a 64-byte SHA-512 digest to the CPace255
  Elligator 2 generator for X25519.
- `std.pqc` initializes shared tables once across worker threads, fixing
  intermittent Ed25519 signing failures during concurrent startup.
- `TlsConfig.spki_pins` supports explicit leaf-key trust and two-key
  rotation. `WsConn.upgrade_stream` accepts connected TCP or TLS streams
  and one optional request header. `WsConn.buffered()` reports read-ahead.
- `TcpStream.set_timeout_ms` sets send and receive timeouts.
  `WsConn.set_read_timeout_ms` changes just the receive timeout for WS
  and WSS. Both preserve blocking mode and ownership.
  On Windows, full socket shutdown interrupts pending I/O even if the peer
  stays connected. A write-side shutdown leaves pending reads intact.
- `std.sqlite` implements `PRAGMA secure_delete` (OFF, ON, FAST) and
  read-only `PRAGMA sweat_change_counter` for comparing committed snapshots
  across connections. Read-only WAL readers now see the current committed
  end mark and release the previous descriptor on offline refresh.
  Revisions detect checkpointed changes even when file timestamps repeat.
  They stay stable when SQLite restarts the WAL to spill uncommitted
  pages and then rolls back.
  Concurrent WAL restarts, checkpoints and journal mode switches preserve
  committed pages and refresh cached rows.
  Large rows can split a table leaf three ways. Deleting rows keeps table
  branches at equal depth and splits full index pages for larger replacement
  keys. `WITHOUT ROWID` tables reserve SQLite's minimum four bytes per cell
  even for keys such as `0`, `1` and the empty string.
  Windows and macOS use native byte-range locks, and Windows connections
  share the WAL index. Windows file flush failures now reach SQLite
  and `std.fs.atomic_write`. Truncating a large WAL preserves index mappings
  held by other connections. Schema loading and nested queries use less
  stack space, fixing crashes on ARM64 workers with the default 256 KiB stack.
- `Command.owned_job()` opts into Windows process-tree cleanup. On Windows
  `Command.setsid()` starts a process group detached from the console and
  preserves redirected streams and job membership. `kill_pid(pid, 0i32)`
  now detects process exit even when the Windows exit code is 259
  (`STILL_ACTIVE`). `std.win32` adds reversible VT console mode and timed
  UTF-16 input batches.

### Mobile targets

- `aarch64-linux-android` and `x86_64-linux-android` produce static
  executables with separate 16 KiB load pages and use `ppoll` for I/O.
  Existing Linux build commands can opt in with `SWEAT_ANDROID=1`.
  SQLite publishes new backups with `RENAME_NOREPLACE` on Android, so
  directories that restrict hard links can still hold backups.
- `ios-arm64` and `ios-simulator-arm64` can now emit an iOS 17 I/O
  worker with a `sweat_mobile_main` entry point. The app links public
  libSystem functions for files, sockets, clocks, randomness and threads.
  Pure library objects retain the iOS 15 deployment target.

### Linux SDK

- The x86-64 SDK links `sgpu` and `smotion` with baseline glibc startup
  code so the loader can start them on CPUs without AVX2.

### Compiler and runtime fixes

- `--valgrind` now reports the handoff from the last reader of a shared
  list to its remaining owner. This fixes false Helgrind race reports on
  indexed writes and appends that reuse the buffer.
- On x86-64, byte searches and counts now check for SSSE3 and POPCNT
  before using them. Integer `count_ones()` and `std.rt.popcnt` also
  work on CPUs without POPCNT. This fixes illegal instructions in
  `sawk`, `sgit merge` and source highlighting in the Android worker.
- `if let _` and `while let _` now check for `.some` or `.ok` just like
  named bindings. Previously the body also ran for `.none` or `.err`,
  which could make a launcher report that a running child had exited.
- Fixed a compiler overflow on inclusive ranges ending at the largest
  `U64` value in stripped x86-64 builds, including Android workers.

## Alpha 1.2 · 1.2.6

[Start a project](README.md#quick-start) or [connect a coding agent](https://sweat.sh/docs/#guide/agents).

### Compiler optimizer, contract verification, and self-build performance

- **Final 3-target optimization & correctness pass (`x64`, `opt`, `codegen`, `wasm`, `codegen_wasm`, `a64`, `codegen_a64`, `stdlib_{src,compress,sqlite,server}`, `packages/{dataframe,sweat-vcs,vector-search}`, `tests/prove_*.py`):**
  - **x86-64 AVX2 `vpshufb` byte-set SIMD & code density (`x64`, `opt`, `codegen`):** added 32-byte AVX2 `vpshufb` + `vpsubb`/`vpsadbw` byte-set SIMD batching up to 8,160 B per flush while sharing existing 16-byte `.rodata` LUTs via `vbroadcasti128` (`0` extra `.rodata` bytes, stateless 73 B `_SW_has_avx2_nobss` keeping zero-BSS ELFs, `40.65x` vs `--no-simd` and `2.25x–2.33x` over 16 B SSSE3), peephole register-state preservation across `jcc` fallthrough & `movzx` forwarding, branchless 3-instruction `unsigned_abs`, bounded `(c - (x % d)) % d` 9 B folding, inductive outer-loop `arr[i]` bound proofs, live `ArgView` across zero-init arrays, zero-spill `register_option` `unwrap_or`, deferred `addr_of`/field call arguments, and constant-LHS ALU without spills — shrinking `compiler` `-176 KB`, `sgit` `-16 KB`, `sgrep`/`tase-httpd`/`sweat-mcp` `-4 KB`, and holding the 96-task Language Index suite at `AvgPk 25.96 KiB` (`MemScore 98.75`, `6.66 KiB` below Metal) and `examples/hello` at exact `840 B`.
  - **WASM32 `9.5 KB` chess / `77 B` add & AArch64 `ldp`/`stp`/branchless polish (`wasm`, `codegen_wasm`, `a64`, `codegen_a64`):** added WASM32 dead const-`if` folding, branch-free block unwrapping, `i64->i32` wrap narrowing, branchless `popcnt`, generalized store memarg folding, straight-line copy/const/zero propagation & BB CSE, live-local `tee` commutative folding (preserving `df == 4` liveness), zero-frame `c in "aeiou"` bitmasks (`32 B`/`25 B`), bottom-tested inclusive `to`/`by K` loops, fused `arr[x+C]`/`arr[x*K+C]` bounds, unsigned range-pair fusion, and NRVO — shrinking `chess.wasm` to **`9,544 B`** (**`12.7%` smaller than Clang `-O3`'s `10,927 B`** while faster on `sp5` & `kw4`), `add.wasm` to **`77 B`**, and `hello.wasm` to `223 B`; added AArch64 consecutive 64/32-bit `ldr`/`str` -> `ldp`/`stp` pairing, `XZR`/32-bit store-to-load forwarding, `X16` 4 KiB page-anchor reuse, branch-over-branch inversion, 5-instruction in-place bounded remainder loops, commutative shifted-register ALU, `cset`/`csetm`/`csinc`/`tst+cinc` branchless idioms, bottom-tested inclusive loops, and 2-instruction frameless leaf getters — shrinking AArch64 `compiler` `-975 KB (-4.28%)`, `sgrep` `-41 KB (-6.23%)`, `tase-httpd` `-25 KB (-4.18%)`, keeping `examples/hello` at exact `792 B`.
  - **Stdlib, packages & pre-release soundness fixes (`stdlib_{src,compress,sqlite,server}`, `packages/{dataframe,sweat-vcs,vector-search}`, `opt`, `codegen`, `codegen_a64`, `tests/prove_*.py`):** upgraded `dataframe` real/int radix sorts (`5.68x` real, `5.20x` int), `sweat-vcs` `U32`-interned LCS diff/merge (`3.37x`), `std.sqlite` bulk inserts (`2.09x–2.31x`, fixing `cached_max_rowid`), `std.server` HTTP formatting (`1.22x–1.29x`), `std.compress` LZ4 decode (`1.24x`), and `vector-search` (`1.33x–1.44x`), all with `0` `safety-audit --strict` findings; fixed `@inline(never)`/DWARF gating and inline panic backtraces in `opt_magnitude_call`/`a64_plain_optimized`, restored two-lane `carry-lane` Pass 3 on top-level `<= 1024`-element arrays, fixed `body_has_continue` to never traverse `NK_ST_VAR.d` source byte offsets, kept explicit `Map.rehash` single-allocation without eager CoW dense reserve, and updated all three Z3 formal proof suites (`prove_checked_math` 385 proofs, `prove_prefix` 12 proofs, `prove_byte_distance` 5 proofs + 7 emitted prefixes).

- **Human-readable language ergonomics & 3-target code-density / byte-set SIMD upgrade (`parser`, `sema`, `x64`, `opt`, `codegen`, `a64`, `codegen_a64`, `wasm`, `codegen_wasm`, `stdlib_src`, `SPEC.md`, `docs/grammar.lark`):**
  - **Human-readable syntax (`parser`, `sema`, `SPEC.md`, `docs/grammar.lark`):** added contextual readable boolean words `and`/`or`/`not` (zero new reserved keywords, preserving existing `or`/`to`/`not` identifiers), contextual inclusive range `a to b` (desugaring to `a..=b`), parallel tuple assignment (`a, b = e1, e2`, `arr[i], arr[j] = arr[j], arr[i]`, `p.x, p.y = p.y, p.x`) and parallel mutable declarations (`a, b := e1, e2`, `var a, b = e1, e2`), and compile-time string/bytes literal containment (`c in "aeiou"`, `c in b"aeiou"` across `U8`, `Int`, and UTF-8 `Char`, lowering to a 1-instruction `bt` bitmask / 2-nibble byte-set SIMD).
  - **x86-64 code density, stack layout & SSSE3 `pshufb` byte-set SIMD (`x64`, `opt`, `codegen`, `stdlib_src`):** added `disp8` stack-slot ordering (`[-8..-128](%rbp)` scalars ahead of `>= 64 B` arrays/aggregates), out-of-line shared cold signed `% const` stubs + 1-cycle dynamic `% d` hot path, exact 16-byte SSSE3 2-nibble `pshufb` ASCII byte-set SIMD (`11.8x–14.8x` vs baseline / `17.7x–21.8x` vs `--no-simd` across all $2^{128}$ ASCII subsets), zero-spill `ArgView`/`StrView` leaf SIMD handlers, branchless `bt + adc`, immediate constant `for ... by K` steps, sound `U8 +/- const` & bounded-`count` overflow elision, inlined `Int.abs`, direct `1..16 B` aggregate returns, direct-to-`sret` `fail`/`?` forwarding, and compact leaf `fmt_decimal_wide` / `decimal_int` — shrinking `compiler` `-680 KB (-3.47%)`, `sgit` `-32.8 KB`, `tase-httpd` `-8.3 KB`, `sweat-mcp` `-8.2 KB`, `sgrep` `-4.1 KB`, and the 96-task Language Index suite `26,376 -> 24,584 B (-6.79%)` where all 4 `R E` code segments fit in 1 single 4 KiB page each (`AvgPk 25.88–26.38 KiB`, `MaxPk 32 KiB`, **`6.3–6.4 KiB` below Metal**, `MemScore 98.73–98.75`, exact `840 B` `examples/hello`).
  - **WASM32 Round 4 & AArch64 NEON `tbl` / density (`wasm`, `codegen_wasm`, `a64`, `codegen_a64`):** added WASM32 `i8x16.swizzle` 2-nibble byte-set SIMD (`10.6x–13.5x`), `local.tee` sink & balanced stack-bridge elimination (with exact `cur_live`/`loc_total_reads` soundness), const `br_if`/empty-block/mask folding, and 5-iter DSE — pushing `chess.wasm` below 10 KB to **`9,866 B`** (`-488 B`, **`9.7%` smaller than Clang `-O3`'s `10,927 B`** while faster on `sp5` & `kw4`) and `hello.wasm` to `223 B` (`add.wasm` `79 B`); added AArch64 NEON `tbl` 2-nibble byte-set SIMD (`3.18x–3.69x` under QEMU), `[-256,-1]` scalar stack-slot ordering (`-33% to -36%` `sub x16` materializations), immediate `by K` bottom-tested loops, sound overflow elision, and hoisted `% const` slow paths (`1.81x` modular/step loop, `compiler` `-213 KB`, `sgrep` `-12 KB`, `tase-httpd` `-8 KB`, exact `792 B` `examples/hello`).

- **Five-round deep optimization campaign across backends, compiler speed, runtime/I/O, crypto/PQC, media/DSP, text/protocols/collections, CLI coreutils & dev tools (`x64`, `elf`, `a64`, `codegen_a64`, `wasm`, `codegen_wasm`, `ast`, `codegen`, `stdlib_{src,extra,strings,linux,crypto2,tls,pqc_sig,media,dsp,flac,text,proto,collections}`, `apps/*`, `tools/sweat-mcp`):**
  - **Round 1 — Compiler backends (TCO, code size & demand-paged ELF):** added general sibling TCO (`jmp`/`b`) with full `addr_of`/defer/drop/slice/asm escape soundness, frameless direct tail-match jump tables, direct 9–16 B Copy aggregate arguments (`ldp`/GPR pairs), trap/branch sharing, and page-free cold-segment folding in 1-page `Seg 0` demand-paged ELF64 (`suite` Peak RSS `29.29 -> 27.38 KiB`, min `16 KiB`, `-4.70 KiB` below Metal, `TimeScore 68.07`, `MemScore 98.68`, stripped x86-64 `compiler` `-338 KiB`, AArch64 `compiler` `-4.18 MB / -15.32%`, `examples/hello` exact `840 B` x86-64 / `792 B` AArch64); upgraded WASM32 Round 3 with local slot coalescing, dead-store elimination, shared trap blocks, and R3 peepholes — shrinking `chess.wasm` to `10,354 B` (`-5.24%` smaller than Clang `-O3` `10,927 B` while faster on both `sp5` `17.31 ms` and `kw4` `14.09 ms`) and `add.wasm` to `79 B`.
  - **Round 2 — Compiler self-build speed & runtime/I/O/strings:** compacted `Ast` to 40 B, added reusable per-function `cg.scratch` arena, eliminated 2,362 `rep movsb` struct copies via `inout cg.{x,bt,dwarf}`, O(F+L) jump threading, and monotonic `fn_panic_cache` — cutting release codegen time by `35.1%`, total self-build time by `24.9%`, and peak compiler arena by `-98.3 MB` (`402.6 -> 304.3 MB`, `-238 MB` total since pre-1.2.5); upgraded `std.io`/`std.strings`/`std.linux` with SWAR decimal/replace/hex, leaf non-recursive `fmt_decimal_wide`, `fstat` single-alloc `read_file` (`6.69x`), and fast `rfind` (`41.84x` `rsplit_once`, `8.70x` `replace_1to1`, `-23.3%` Page-0 I/O code size).
  - **Round 3 — Crypto, TLS 1.3 & Post-Quantum Cryptography (constant-time, OpenSSL-verified):** upgraded BLAKE3 (`3.25 GB/s`), constant-time Karatsuba-14 Poly1305 (`2.39 GB/s`), ChaCha20-Poly1305 (`1.47 GB/s`), TLS 1.3 (`1.10 GB/s`), X.509/URL/PEM/Base64 (`1.4x–4.8x`), XKCP 6-lane complemented Keccak-f[1600]/SHAKE (`1.23x` SHAKE256, `1.09x` ML-KEM-1024), fused radix-4 NTT/INTT stack-resident ML-DSA-65/87 (`1.23x–1.36x`), Karatsuba 10-limb Ed25519 comb/wNAF (`1.85x` keygen / `2.07x` sign / `1.57x` verify), constant-time 10-limb Montgomery ladder X25519 (`9.68x`), 8×-unrolled SHA-256/384 & contiguous-stack HMAC (`1.28x`/`1.58x`/`2.22x`), and 4-lane bitsliced Boyar-Peralta AES-128-GCM (`2.75x`/`2.70x`, 0 branches / 0 table loads).
  - **Round 4 — Media, PDF, audio/DSP, FLAC, text, protocols & collections:** upgraded PNG/JPEG/QOI/BMP/PDF/Font (`3.53x` BMP decode, `2.71x` BMP encode, `2.07x` linear-Bytes PDF, `1.71x` QOI encode, `1.13x–1.41x` JPEG decode), FLAC (`1.17x` encode / `1.13x` decode with 0-call leaf Rice & Slice-by-4 CRC-16), and DSP (`13.54x` tiled AVX2/NEON 64-tap FIR, `1.82x` radix-4 SIMD 4096-pt FFT, `1.45x` native-F32 RealFFT); upgraded RFC 2822 (`5.11x`), RFC 3339 (`4.78x` parse / `2.79x` format), UTF-8 codepoints (`4.23x`), QUIC/HTTP3/QPACK/Mail (`3.55x`, delegating QUIC header protection directly to constant-time `std.pqc.aes128_encrypt_block`), AVX2 `BitSet` (`2.37x`), `BTreeMap` (`1.71x`), TOML (`1.60x`), Deque (`1.50x`), and XML (`1.44x`).
  - **Round 5 — CLI coreutils & developer infrastructure:** optimized 12 coreutils under `"unsafe": "forbid"` with `0` `safety-audit --strict` findings and `-69.5 KB` net stripped binary size (`stail` `41.84x` seekable / `2.33x` pipes, `sbat` `8.35x–20.12x`, `scmp` `12.3x`, `smd` `4.07x–8.47x` & `-54.3%` binary size, `shead -c` `6.01x`, `star -tvf` `4.69x`, `sdu --by-ext` `4.24x`, `sfd` & `spaste` `2.03x–2.24x`); optimized `sweat-mcp` (`2.00x–6.45x` oneshot via lazy single-tool catalog & raw JSON section slicer, `2.88x` stdio search via flat SIMD `SearchIndex`, `-14.4 KB` binary, `-44 KiB` Peak RSS), `sgrep` (`4.84x–5.47x` regex alternation prefilter, `2.82x–3.05x` `--json`/`-r`, `2.20x` `-Fi`, up to `15.3 GB/s` `-Fc`, reduced `sys.swt` unsafe findings `163 -> 155`), and `sgit`/`seval`/`sgpu` (`1.05x–1.24x`, smaller binaries, `0` `safety-audit --strict` findings).

- **Three-round compiler, stdlib, contract verifier, CLI & packages performance overhaul (`x64`, `codegen`, `a64`, `codegen_a64`, `wasm`, `codegen_wasm`, `lexer`, `parser`, `sema`, `opt`, `mem`, `types`, `regalloc`, `guarded_index`, `contract_verify`, `stdlib_src`, `stdlib_compress`, `stdlib_sqlite`, `stdlib_server`, `apps/*`, `packages/*`):**
  - **x86-64 backend (`x64`, `codegen`):** added AVX2+SSE2 integer SIMD auto-vectorization (`U8`/`I32`/`U32`/`I64`/`U64`/`ISize`/`USize` bitwise, `wrapping_add`/`wrapping_sub`, scalar broadcast, and reductions on `for`/`while` loops over `List` and `[T; N]` — `22.99x` on `u8` XOR, `7.56x` on `i32` wrapping add, `6.39x` on `u64` wrapping sum, preserving OOB traps and bottom-tested entry guards), O(1) compact jump tables for payload enums (owned/`ref`/`Box`/drop/`OR`/`bind` defaults, `1.07x` VM dispatch), and zero-spill deferred owned Copy scalar call arguments (`-292 KiB` on stripped `compiler`, keeping `examples/hello` exact `840 B`).
  - **AArch64 backend (`a64`, `codegen_a64`):** added PIE-safe O(1) `.rodata` relative jump tables (`1.29x`, zero `.rodata` relocations), exact 8-lane NEON `dot_f32_blocks` (`3.38x`, 1,360/1,360 bit-exact across 7 modes), branchless `CSEL` + `TBZ`/`TBNZ` + `MADD`/`MSUB` + `UBFM` peepholes (`1.42x`, `-40 KiB` on AArch64 `compiler`), and NEON integer SIMD auto-vectorization (`5.27x`, keeping `examples/hello` exact `792 B`).
  - **WASM32 Round 2 (`wasm`, `codegen_wasm`):** added zero-frame portable Self-TCO (`loop`+`br`, zero `0x12` opcodes, `6.78x` on tail sum, `gcd_tco` `155 B -> 29 B`), integer SIMD128 auto-vectorization (`60.78x` on `u8` XOR, `17.94x` on `i32` wrapping add, `5.64x` on `u64` wrapping sum), multi-pass peephole offset folding, statement-form `select`, scaled-address CSE, and 4× unrolled FNV-1a — shrinking `chess.wasm` by `-7.4%` (`12,607 B -> 11,673 B`) and beating Clang `-O3` on both chess perft suites (`sp5` `18.02 ms` vs `18.06 ms`, `kw4` `14.10 ms` vs `14.99 ms`) while keeping `add.wasm` at `83 B` and `examples/hello.wasm` at `226 B`.
  - **Compiler frontend, sema, regalloc & memory (`lexer`, `parser`, `sema`, `opt`, `mem`, `types`, `regalloc`, `guarded_index`):** replaced 32 B `NodeMeta` with an 8 B flat table + paged 24 B `meta_ext`, added O(1) `RaScratch.iv_ht`, reusable `Parser.scratch` and `SemaScratch` arenas, word-based `lookup_kw` (`5.2 KB -> 1.6 KB`), and zero-alloc `BorrowState.moved_hi` — cutting release self-build time by `21.2%` (`-1.24 s`), `apps/sgrep` compile time by `28.9%`, and compiler `arena_peak_bytes` by `22.8%–28.4%` (`-117` to `-123 MB`).
  - **Static contract verifier (`contract_verify`):** added per-exit refutation & proof tracking, modular congruence (`% M`) and bounded-domain exact evaluation (`<= 512` states), overflow-safe span checking, flow-sensitive local `var` tracking with sound loop invalidation, context-sensitive call-site `requires` verification (`blame=caller`), and callee `ensures` propagation — statically proving valid contracts (eliding `E2009` runtime checks) and catching all 6/6 `rattle.fast/Benchmarks` planted bug classes (`E1910` with concrete counterexamples).
  - **Core stdlib, compression, SQLite & server (`stdlib_src`, `stdlib_compress`, `stdlib_sqlite`, `stdlib_server`):** upgraded `std.json.parse` (`258.8 MB/s`, `2.08x`) and single-alloc `std.json.serialize` (`869.0 MB/s`, `3.21x`), zero-split RFC 9110/9112 `std.http` request/response parsers (`5.14x` / `4.67x`), exact compile-time ASCII DFA + 64-state stack Pike VM in `std.regex` (`9.83x–10.42x`, strict ReDoS bounds intact), compact 32-bit bucket `Map`/`Set` (`1.80x–2.21x`), leaf DEFLATE fast scanner + Double-Fast Zstd + 64-bit bit-writers (`gzip L1` `911 MB/s` / `1.42x–3.72x`, `zstd L1` `752 MB/s` / `2.24x–3.01x`, `zstd L3` `459 MB/s` / `3.49x–5.83x` beating `/usr/bin/zstd -3` in speed & size), fast 1–3 B SQLite varints & cached record encoding (`sqlite_idx_lookup` `2.03x`, `pk_lookup` `1.27x`), and O(1) `HttpRouter` + single-alloc response formatting (`3.02x` format, `1.62x` router).
  - **Ecosystem CLI tools & core packages (`sbase`, `shex`, `stoml`, `suniq`, `scut`, `ssed`, `sawk`, `packages/records`, `dataframe`, `sweat-ui`, `sweat-vcs`):** flat-arena `stoml` (`5.7x–111.5x`), chunked zero-`?`-inner-loop `sbase` (`13.3x–16.3x`) & `shex` (`2.3x–4.9x`), zero-alloc counted `suniq` (`3.0x`), register-resident `scut` (`1.5x–2.3x`), literal/tight-quantifier `ssed` (`1.4x–7.35x`, `0.227x` of GNU `sed`), and lazy-span/slot-table `sawk` (`1.6x–2.14x`), all under `"unsafe": "forbid"` with `0` `safety-audit --strict` findings; zero-alloc ASCII CSV + dense joins/aggs in `dataframe` (`1.9x–2.3x` CSV, `1.4x` join), O(N) `reconcile_tree` (`86.8x–88.7x`) + `LayoutCache` (`3.0x–4.0x`) + SWAR pixel blending & VROOOM tile-stealing (`4.4x–7.7x` CPU ref, `1.6x–2.0x` VROOOM) in `sweat-ui`, and ring-buffer SHA-1 (`1.73x`) + incremental stat-cached checkout (`5.5x–6.2x`) + bulk Git delta (`2.64x`) in `sweat-vcs`.

- **WASM32 SIMD128 auto-vectorization, `dot_f32_blocks`, O(1) `br_table`, and branchless `select` (`wasm`, `codegen_wasm`):**
  fixed a pre-existing off-by-two opcode offset in `SIMD_I64X2_EXTRACT_LANE` /
  `SIMD_F32X4_EXTRACT_LANE` / `SIMD_F64X2_EXTRACT_LANE`; lifted WASM32 SIMD128
  auto-vectorization across all 14 `SimdLoopPlan` kernels (`F32`/`F64` sum, dot,
  pair, scale, saxpy, mix, and `U8` nonzero/zero count) for both `for` and
  `while` loops, `USize`/`ISize`/`Int`/`U64` indices, promoted and stack
  accumulators, and `ref`/`inout` `List` & fixed-array parameters with 2×
  unrolled 32B/iter register-resident `i32`/`v128` loops; added bit-exact
  8-lane SIMD128 `dot_f32_blocks` (`21.18x` on `std.math.dot_f32`, `18.41x` on
  `f32` SAXPY, `1.62x` on bit-exact `f64` dot); added typed-block O(1)
  `br_table` lowering for dense integer/`Char`/enum `match` (with 64-bit
  anti-wrap clamping and VRF 32-bit fast-path) and trap-safe branchless
  `select` for nested scalar `if/else` (`2.93x` on branchless clamp with zero
  shadow-stack memory ops), plus multi-pass bytecode peepholes while keeping
  `add.wasm` at `83 B` and `examples/hello` at `226 B`.
- **x86-64 demand-paged static PIE layout, relocated `SWLN` backtraces, and hot-loop codegen (`elf`, `x64`, `codegen`, `codegen_a64`):**
  fixed `--strip` block pin reclamation (`cg_block_try_reclaim_pins` /
  `a64_block_try_reclaim`) to protect `cg.ret_val_slot`; added demand-paged
  multi-segment `PF_R|PF_X` ELF64 layout with 1-page virtual guard gaps,
  AST-estimated leaf kernel packing, and multi-segment relocated `SWLN` panic
  backtraces (preserving `0 PT_INTERP`, `0 RWX`, NX `PT_GNU_STACK`, separate
  `PF_R` `.rodata`, and exact `840 B` x86-64 / `792 B` AArch64 `hello --strip`);
  added 64-bit byte-bitset quantifier lowering, bounds-free SSE2 prefix-scan
  tails, dead prefix-DP zero-init elision with 1-CMOV max-plus-1, 6-way
  dual-accumulator modular products with fused unsigned constant remainders,
  Kernighan `popcnt` loop lowering, and 2-step modular Fibonacci — cutting
  96-task Language Index average Peak RSS by `23.5%` (`38.04 KiB -> 29.12 KiB`,
  beating Metal's `32.71 KiB` with full ELF hardening), beating Metal on 40×
  pure compute (`66.39 ms` vs `66.79 ms`), and shrinking `suite` (`-7.65%`),
  `sweat-mcp`, `sgrep`, `sgit`, and the compiler binary (`-102 KiB`).
- **Core algorithms, `std.math`, float formatting, and HNSW vector search (`stdlib_collections`, `stdlib_extra`, `stdlib_src`, `packages/vector-search`):**
  upgraded `sort_unstable[T: Ord]` to zero-allocation Pattern-Defeating
  BlockQuicksort (`pdqsort`) plus in-place American Flag MSD radix for integer
  types (`5.04x` on 200k `Int`, `2.20x` on 200k `F64`); added 3-pass L1
  MSD+LSD hybrid radix sorts (`1.87x` on `sort_ints`, `1.72x` on
  `sort_u64_pairs`) plus new IEEE-754 order-preserving `sort_f64s` (`4.14x`
  faster than pdqsort / `9x` over baseline), `sort_f32s` (`6.58x`), and
  `sort_i32s`; upgraded `BinaryHeap` to branchless Floyd bottom-up sift-down
  with reusable scratch APIs and `select_nth_unstable` to Floyd-Rivest `SELECT`
  (`3.88x`); added `@forbid(unsafe)`-callable `UnionFind`, `dijkstra`,
  `toposort`, and Myers 64-bit `edit_distance` (`20.7x` over DP); upgraded
  `fmt_f64` (`2.29x`) and `String.from_f64` (`2.24x`) with bit-exact 128-bit
  fast paths, `std.math` (`atan` `5.31x`, `sincos` `1.30x`, `exp` `1.21x`, `ln`
  `1.15x`, `<= 1 ULP` and 3-target bit-identical), SWAR 8-digit decimal parsing
  (`1.35x`), and HNSW `HnswScratch` reuse (`1.14x–1.18x`, `~655x` fewer build
  allocations).
- **CLI & developer tools performance overhaul (`sjq`, `sloc`, `syq`, `sfzf`, `scsv`, `ssort`, `sdiff`, `sgrep`, `records`, `sweat-mcp`, `sweat-vcs`):**
  added zero-DOM RFC 8259 streaming validation & spaced-JSON shape replay in
  `sjq` (`19x–62x`), reusable-buffer `pread_at` + SIMD LUT scanning + dynamic
  work-stealing in `sloc` (`9.1x`), zero-copy span-to-`JsonDoc` YAML parsing &
  zero-DOM sequence counting in `syq` (`13x–18x`), AVX2 anchor skipping &
  zero-copy mmap spans in `sfzf` (`4.7x–6.9x`), continuous AVX2 projection &
  zero-alloc quoted parsing in `scsv` (`3.6x` quoted `--where`), parallel
  MSD/LSD keyed radix sorting in `ssort` (`2.1x–4.75x`), AVX2 `mem_last_diff`
  suffix trimming & `fstat`/`mmap` `-q` fast-path in `sdiff` (`5x–21.8x`),
  dynamic decoder affinity & bulk byte ops in `sgrep -z` (`2.27x`, nearly `2x`
  faster than `rg`), lazy dictionary/doc loading & zero-DOM schema indexing in
  `sweat-mcp` (`6.2x` startup), and bucketed `pread_at` pack reads + shared
  `PackStore` merge-train caching in `sweat-vcs` (`5.25x` pack verify, `1.98x`
  50-agent AST merge train) — all passing `safety-audit --strict` (`10/10`).

- **Contract-seeded optimizer & bitwise verification (`contract_verify`, `opt`, `guarded_index`):**
  added bitwise interval analysis (`&`, `|`, `^`, `<<`, `>>`) and pure bitwise
  elision to the static contract verifier; seeded `opt.swt` value-range proofs
  and `guarded_index.swt` bounds proofs from function `requires` clauses across
  x86-64, AArch64, and WASM32; widened `RANGE_LOCALS` to 16 with bitwise/shift
  range propagation so readable contracts eliminate redundant overflow and
  bounds checks automatically.
- **Register allocator & x86-64 codegen (`regalloc`, `x64`, `codegen`):**
  enabled caller-saved scratch GPRs (`R8`/`R9`) on clean call-free fast paths
  in `fails` functions via precise exit/fail/try clobber tracking (lowering
  the scratch GPR threshold from 3 to 2); added store-to-ALU/CMP forwarding,
  redundant `movzx` u8 elision, identity-cast unwrapping, direct `addr_of` and
  bounded add/sub `lea`, zero-`movzx` byte stores, and zero-spill cheap-scalar
  saturating/checked intrinsics.
- **Faster compiler self-build & lower memory (`mem`, `x64`, `guarded_index`, `elf`, `baremetal`, `sys`, `lexer`, `parser`, `ast`, `types`):**
  cached 64-bit hashes in `Interner` and `ro_ht`, staged immortal string
  literals directly in `.rodata` tail, added monotonic `BranchMap` remap
  cursors and 64-bit word function moves, replaced per-helper whole-program
  scans with a lazy `GiCallIndex` shared across all three backends, streamed
  static PIE and multi-section ELF images directly to disk with zero-copy
  `.text`/`.rodata` borrowing, switched `NodeMeta.const_val` reads/writes to
  single 64-bit ops, and skipped unnecessary `macro_line`, `Span`, and leaf
  AST-depth work on hot parse paths — cutting compiler self-build median
  time by `11.5%` (`4.76 s -> 4.21 s`), Peak RSS by `43.4 MiB`, and debug
  arena peak by `60.5 MB` with bit-exact `stage2 == stage3`.
- **x86-64, AArch64, and WASM32 backend codegen (`x64`, `codegen`, `a64`, `codegen_a64`, `wasm`):**
  added x86-64 64-bit/32-bit bitwise logic-flags forwarding (`and`/`or`/`xor`
  eliding redundant `test r, r`) and nested 64-bit identity-cast unwrapping
  for zero-spill cheap scalars; added AArch64 cached-hash `.rodata` dedup,
  register-indexed/immediate zero-spill `load_u*`/`store_u*`, X29 store-to-load
  forwarding, `uxtb`/`uxth` and back-to-back `mov` elision, immediate 64-bit
  `adds`/`subs`, and fused `cbz`/`cbnz`/`cmp + b.cond` branches across `if`,
  `else if`, and `while` — cutting the AArch64 compiler binary by `562 KiB`
  and AArch64 cross-compile time by `13.6%` (`6.91 s -> 5.97 s`); added
  WASM32 compaction peepholes (`const 0; eq -> eqz`, NaN-safe integer
  comparison inversion, algebraic identity elision, and double-`eqz` branch
  elision).

- **WASM32 backend codegen, compaction, VRF, and bulk-memory (`wasm`, `codegen_wasm`):**
  inlined trap-only `() -> ()` helpers directly to single-byte `unreachable`,
  eliminated dead unread locals and `local.set; local.get` temporary spills,
  added 2-pass bytecode peepholes (`extend+wrap`, `const 0; extend`,
  `tee; drop -> set`, `pure; drop`), switched `NK_EX_ARRAY_REP` zero-init,
  `INTR_COPY_BYTES`, `rt_memcpy`, and `rt_bzero` to bulk-memory `memory.fill`/
  `memory.copy` (`-360 B` per runtime module; `-15.2%` stripped WASM exports),
  added zero-spill method `.rotl`/`.rotr` and constant-count 32-bit `i32.rotl`/
  `i32.rotr`, added zero-scratch checked const-mul/add/sub/shift and compound
  `arr[base + C]` dominating VRF narrowing with void `if-else` immutable VRF
  joins, nested void `if (A && B)` blocks, `if cond { continue/break }` →
  `br_if`, condition-inversion branch flips, multi-arg zero-copy inline
  aliasing, and straight-line leaf inlining — shrinking `add.wasm` by `9.8%`
  (`92 -> 83 B`) and `chess.wasm` by `14.0%` (`14,659 -> 12,607 B`) while
  accelerating chess perft by `1.15x` on `sp5` (`20.92 -> 18.27 ms`, `95.4%`
  of Clang `-O3`) and `1.08x` on `kw4` (`15.67 -> 14.57 ms`, `98.9%` of Clang
  `-O3`).
- **Hardware FP intrinsics, direct-XMM codegen, and F32/sub SIMD (`types`, `sema`, `opt`, `realtime`, `x64`, `rt_emit`, `codegen`, `a64`, `codegen_a64`, `wasm`, `codegen_wasm`, `macho_pe`, `std.math`):**
  added `@realtime`-safe `std.rt` hardware FP intrinsics (`f32_abs`, `f64_abs`,
  `f32_floor`/`ceil`/`trunc`, `f64_floor`/`ceil`/`trunc`, `hw_fma_ok`,
  `hw_f32_fma`, `hw_f64_fma`) across all four native/WASM backends (CPUID-guarded
  SSE4.1 `roundss`/`roundsd` + FMA3 `vfmadd213ss`/`sd` with register-preserving
  baseline SSE2 fallback on x86-64, mandatory `fabs`/`frintm`/`frintp`/`frintz`/
  `fmadd` on AArch64 Linux & macOS, single-byte MVP `f32`/`f64` opcodes on
  WASM32, and baseline-safe PE lowering on Windows); added exact IEEE-754
  single-rounding `std.math.fma(x: F64, y: F64, z: F64)` (hardware FMA +
  128-bit integer fallback), inlined pure leaf `std.math` helpers with direct
  SSE flag branches (`gen_compare_flags` for `<`/`<=`/`>`/`>=` and `x == x`/
  `x != x` NaN checks), direct `movss` lowering for `f32_from_bits(load_u32)`,
  folded `addss`/`mulss` struct-field loads, dead `xmm0 -> rax -> xmm0` float
  return elision, loop-hoisting `reduction_call` support for module-qualified
  pure calls and `comptime if`, exact IEEE-754 elementwise subtraction
  (`pair_sub`: `vsubps`/`vsubpd`/`fsub.4s`/`fsub.2d`/`f32x4.sub`/`f64x2.sub`),
  and WASM32 `f32x4` SIMD128 auto-vectorization — delivering `3.57x` on
  `clamp_fma_abs_f32`, `2.77x` on `floor_ceil_trunc_f64`, and `5.72x` on
  `sub_f32_simd`.
- **Binary size reduction, runtime allocator security, and WASM32 string speed (`codegen`, `codegen_a64`, `codegen_wasm`):**
  added hash-consed out-of-line Return-Cleanup Drop-Suffix DAGs (void, `sret`,
  and register returns), direct `sret` error writes on `Result` `?` failure,
  and zero-spill deferred call arguments (immortal `.rodata` literals,
  fixed-home/callee-saved `ref`/`inout` locals & params, and constant scalars)
  across both x86-64 and AArch64, plus direct `movdqu` memory-to-memory copies,
  immediate call-temp frame reclamation, and direct string-literal/local
  operand loading on x86-64 — shrinking stripped real binaries by `8.1%–15.3%`
  (`sweat-mcp` `-15.25%` x64 / `-13.60%` AArch64, `sgit` `-10.00%` x64 /
  `-7.59%` AArch64, `seval` `-8.13%`, `sweat` compiler `-9.40%` / `-2.0 MB`)
  while keeping `examples/hello --strip` at exact `840 B` (x86-64) and `792 B`
  (AArch64); hardened AArch64 `_SW_alloc` (`>= 2^63` guard, carry-checked bump
  wrap, `mmap == 0` guard) and replaced 1-byte slab/large-cache zeroing loops
  with 16-byte `stp xzr, xzr`; hardened WASM32 `rt_free`/`rt_rc_*` with
  `0xdeadf00d` double-free/UAF poisoning, immortal `.rodata` rejection, slab
  class validation, and live-counter underflow traps; added 16-byte SIMD128
  (and 8-byte scalar `--no-simd`) prefix skipping in WASM32 `rt_str_cmp`
  (`3.70x` on 257 B prefixes) and direct `.rodata` `println`/`print` lowering
  shrinking `examples/hello` on WASM32 by `55.86%` (`512 B -> 226 B`).

### Audio, DSP, graphics, vector math, SIMD, and GPU (`std.dsp`, `std.audio`, `std.flac`, `std.image`, `std.font`, `std.vecmath`, `std.simd`, `sweat-gpu`)

- **Real-time audio synthesis, effects, MIDI SMF, and FLAC (`std.dsp`, `std.audio`, `std.flac`):**
  added `@realtime`, `@forbid(unsafe)`-callable DSP primitives: PolyBLEP
  `Oscillator` (`Waveform`: `Sine`/`Saw`/`Square`/`Triangle`/`Pulse`),
  `NoiseGenerator` (`White`/`Pink`/`Brown`), `Adsr` envelope, Cytomic ZDF
  `Svf` (`Lowpass`/`Highpass`/`Bandpass`/`Notch`/`Peak`/`Allpass`),
  fractional `DelayLine`, stereo Schroeder-Moorer `Freeverb`, `Compressor`,
  `Limiter`, musical pitch helpers (`midi_to_freq`, `freq_to_midi`,
  `semitones_to_ratio`, `cents_to_ratio`), `pan_mono_to_stereo`,
  `stereo_width`, `fft_magnitudes_f32`, `fft_power_db_f32`, and
  `fft_convolve_f32`; added zero-libc Standard MIDI File (SMF Format 0 & 1)
  `midi_decode`/`midi_decode_with_limits`/`midi_encode` with running status
  and strict VLQ/track/SysEx bomb caps; upgraded FFT/RFFT to Radix-4 DIT
  (`3.13x` `Fft` 4096, `3.09x` `FftF32` 4096, `3.82x` `RealFftF32` 4096),
  polyphase `Resampler` (`10.82x` Q2), bulk PCM/WAV conversion (`7.93x` PCM
  S16, `6.28x` WAV S16), stereo/buffer mixing (`2.98x`), and raw-pointer
  `clz`/specialized-LPC/MD5 FLAC (`2.70x` decode, `2.32x` encode, `2.44x` MD5;
  bit-exact against `flac -d`/`ffmpeg` and 7,700 hostile fuzz streams).
- **Image codecs, 2D anti-aliased vector graphics, filters, and font rasterizer (`std.image`, `std.font`):**
  added zero-libc QOI v1.0 (`qoi_encode`/`qoi_decode`/`qoi_decode_with_limits`),
  BMP (`bmp_encode`/`bmp_decode`/`bmp_decode_with_limits`), PPM P6
  (`ppm_encode`/`ppm_decode`/`ppm_decode_with_limits`), and magic-sniffing
  `image_decode`/`image_decode_with_limits` with strict `ImageLimits` and
  overflow hardening; added AA `fill_circle_aa`, `stroke_circle_aa`,
  `draw_line_aa`, `fill_triangle_aa`, `fill_polygon`, `draw_quad_bezier`,
  `draw_cubic_bezier`, `BlendMode` (`SrcOver`/`Src`/`Add`/`Multiply`/`Screen`)
  + `blit_blend`, `fill_linear_gradient`, `fill_radial_gradient`, O(1)/px
  3-pass `box_blur`/`gaussian_blur`, Catmull-Rom `resize_bicubic`, `crop`,
  flips/rotations, `premultiply_alpha`/`unpremultiply_alpha`, and
  `generate_mipmaps`; eliminated per-block JPEG allocations and per-pixel
  divisions/copies across PNG, JPEG, 2D raster, and `std.font` — delivering
  `18.87x` on `fill_rrect`, `7.24x` on `resize_nearest`, `4.87x` on
  `blit_alpha`, `3.24x` on `resize_bilinear`, `2.82x–2.83x` on JPEG decode,
  `2.54x` on PNG encode, `2.11x` on JPEG encode, and `1.84x` on PNG decode.
- **Vector math, perceptual color spaces, audio/pixel SIMD, and `sweat-gpu` layouts (`std.vecmath`, `std.simd`, `packages/sweat-gpu`):**
  added lazy-initialized 256-entry exact `F32` sRGB LUT (`srgb8_to_linear`,
  `81.07x` on `Color.from_rgba_u32`), `Oklab` + HSV/HSL/Oklab/luminance/
  premultiply/Reinhard/ACES tone mapping on `Color`, `smoothstep_f32`,
  `smootherstep_f32`, `barycentric_2d`, `Vec2.{rotate, angle}`,
  `Vec3.{refract, project}`, `Transform`, `Mat4.{normal_matrix, decompose,
  transform_points_batch}` (`8.39x`), `Aabb.{surface_area, longest_axis}`,
  division-free `ray_aabb_inv` (`1.82x`), `point_segment_dist_sq`, `Capsule`,
  `ray_capsule`, and faster `Mat4.try_inverse` (`1.50x`) / `mul_mat4` (`1.37x`);
  added auto-vectorized `std.simd` audio & pixel kernels (`f32_energy` `6.80x`,
  `f32_lerp` `25.53x`, `f32_sqrt`, `f32_sub`, stereo interleave/deinterleave,
  `f32_to_s16_le`/`s16_le_to_f32` at `261 M samples/s`, `u8_rgba_to_bgra`
  `14.95x`, branchless SWAR `u8_premultiply_rgba` `1.69x`, and
  `u8_blend_over_rgba` `1.63x`); added `@forbid(unsafe)` std140/std430
  `UniformPacker`, `VertexLayoutBuilder`, `Mat3` packing, and SPIR-V stage I/O
  validation (`find_input`, `find_output`, `validate_stage_link`) to `sweat-gpu`.

### Standard library performance (`std.compress`, `std.xz`, `std.pqc`, `std.sqlite`, `std.collections`, `std.strings`, `std.core`, `std.json`, `std.regex`, `std.toml`)

- **Compression encoders, decoders, checksums, and XZ (`std.compress`, `std.xz`):**
  added level-aware RFC 8878 Zstandard compression (`L1` fast hash + entropy
  prefilter at `735 MB/s` / `1,258 MB/s` random; `L2..L5` 4 MiB cross-block
  sliding window + lazy chain; `L6..L19` 8 MiB window + cascading lazy match),
  full 0..255 2-state FSE-compressed Huffman weights, treeless Huffman reuse,
  and adaptive Predefined/RLE/Custom/Repeat FSE sequence tables — cutting
  `codegen x4` size by `39.6%–46.5%` and beating `/usr/bin/zstd -3/-6/-9`
  ratio (`270.9 KB` vs `293.9 KB` at L3, `247.8 KB` vs `254.0 KB` at L6,
  `240.2 KB` vs `245.0 KB` at L9); upgraded DEFLATE/zlib/gzip encoders (zero
  input copy, 64-bit XOR+`ctz` match extension, dedicated fast `L1` at
  `312–329 MB/s` / `1.76x–1.86x` / `1.64x` faster than C `zlib -1`, `L6` at
  `110 MB/s` / `1.52x` / `1.96x` faster than C `zlib -6`, `L9` `2.50x` faster
  than C `zlib -9`), LZ4 block/frame compressors (`691 / 644 MB/s`, `+18%`,
  `3.0–6.3 GB/s` on random/text), 128-byte SWAR Adler-32 (`10.7 GB/s`, `1.60x`,
  `2.42x` faster than C `zlib`), and call-free 6-arg XZ/LZMA2 decompression
  with slicing-by-8 CRC-64-XZ (`3.28x`, `26.9 -> 88.4 MB/s` on the 20 MB
  bootstrap binary). Added 4-stream interleaved Zstd Huffman decoding with
  compact `4 KiB` `U16` LUT, tight non-`fails` call-free Zstd sequence and LZ4
  block/frame fast loops, zero-copy direct-into-`Bytes` one-shot decoding
  (strictly bounded by `max_output` and ratio caps), inlined 4-lane
  `xxh64_raw`/`xxh32_raw`, and a 10-bit DEFLATE primary lit/len LUT —
  accelerating Zstd decompression by `4.87x` (`453 -> 2,325 MB/s`), LZ4 block
  decompression to `6,038 MB/s`, LZ4 frame decompression to `3,348 MB/s`, and
  DEFLATE inflate to `807 MB/s` (`+31%` faster than Python/C `zlib`).
- **Constant-time post-quantum cryptography, SHA-3/SHAKE, Ed25519, and AEAD (`std.pqc`):**
  replaced hardware divisions in FIPS 204 ML-DSA-65/87 with constant-time
  Montgomery/Barrett NTT/INTT and division-free `Decompose`/`HighBits`
  (`4.5x–6.4x` faster across keygen/sign/verify, byte-identical to OpenSSL
  4.1.1); replaced FIPS 203 ML-KEM-1024 modular arithmetic with constant-time
  Barrett NTT/INTT mod `3329` and division-free `Compress_d` (`3.21x–3.85x`
  faster: `68 / 76 / 101 us`); upgraded FIPS 202 Keccak-f[1600] & SHA-3/SHAKE
  sponge to 2-round unrolled constant-time permutation + 64-bit lane absorb/
  squeeze (`9.64x–10.06x` faster: `426–523 MB/s`); upgraded RFC 8032 Ed25519
  to constant-time Ref10 10-limb comb basepoint mult + Straus/wNAF public
  verify (`43.5x` keygen `43 us`, `39.3x` sign `95 us`, `27.9x` verify
  `148 us`, byte-identical to OpenSSL); and accelerated SHA-384 (`1.93x`,
  `271 MB/s`), Poly1305 (`2.44x`, `1.69 GB/s`), ChaCha20-Poly1305 (`5.00x`
  encrypt / `2.01x` decrypt, `1.19 GB/s`), and BLAKE2b (`1.54x`, `536 MB/s`).
- **Pure-Sweat embedded SQLite, collections, and strings (`std.sqlite`, `std.collections`, `std.strings`):**
  eliminated handle copies via in-place `Mutex[List[...]]` ownership, added
  fast BE/LE `bswap` codecs, O(1) rightmost-leaf B-tree appends/splits,
  eviction-safe cursor leaf caching, lazy 1/2-column decoding, single-pass
  index checks, cached zero-copy prepared `INSERT`/point `SELECT`, direct
  group aggregation, and hash-join execution for unindexed equi-JOINs —
  accelerating unindexed equi-JOIN+ORDER BY `305.4x` (`4,460 -> 14.6 ms`),
  50k PK lookup `12.17x`, 20k on-disk/WAL transactions `8.59x–10.18x`, and
  100k-row on-disk lookup `2.26x` (`699 ms` vs Python C `sqlite3` `808 ms`,
  `13%` faster than C `sqlite3`; `insert_100k` `9.5x` to `74 ms`, `group_by`
  `18 ms` tied with C `sqlite3`); upgraded `std.collections` (`sort_strings`
  hybrid MSD radix + 8B LCP `1.64x–3.84x`, SoA `LruCache` `1.88x`,
  `BloomFilter` `1.28x–1.62x`, TimSort `sort_stable` `1.39x–1.51x`, word-level
  `BitSet` `1.07x–1.13x`) and `std.strings` (`count_substr` `2.63x`,
  `Builder.append_hex_u64` LUT `2.42x`, 8B `trim_ascii` `1.55x`).
- **Core collections, decimal formatting, JSON, Regex, and TOML (`std.core`, `std.json`, `std.regex`, `std.toml`):**
  packed 15-bit high hash fingerprints into live 64-bit `Map`/`Set`/TOML
  bucket entries with zero memory overhead (`1.67x–1.82x` faster `String` map
  lookups and collision probes); added division-free 200-byte pair-table
  decimal formatting and CoW-safe `Bytes` bulk appends (`1.66x` faster
  `push_u64`/`push_int`); split `std.json` scalar leaf parsing and bulk
  serialization (`2.36x` faster 4096-element array parse, `1.73x` faster
  serialize); and added compile-time SIMD literal-prefix, 1–2 byte, range,
  and `^`-anchor prefilters to `std.regex` (`2,215x–97,445x` faster on 1 MB
  inputs while preserving the `O(N*M)` ReDoS-proof Pike NFA).
- **Networking, TLS/QUIC, mail, archives, parsers, encodings, crypto & core security hardening + speedups (`std.url`, `std.dns`, `std.tls`, `std.http`, `std.ws`, `std.quic`, `std.mail`, `std.archive`, `std.base64`, `std.base32`, `std.xml`, `std.toml`, `std.pqc`, `std.bin`, `std.zeroize`, `std.collections`, `std.strings`):**
  - *Networking, TLS, QUIC & Mail:* enforced RFC 3986 scheme/authority/port
    validation and accelerated `percent_encode`/`percent_decode` (`2.79x–3.97x`
    mixed, `152.7x` clean decode); enforced strict RFC 1035 DNS label/wire caps
    (`<= 63 B` labels, `<= 255 B` QNAME, no embedded `.`/controls); closed IP-SAN
    `.trim()` bypass, enforced RFC 8446 §4.2.3 ECDSA curve-to-scheme binding,
    hardened DER multi-byte tags, pre-sized TLS record buffers (`1.58x`
    AES-128/256-GCM), and added complete `secure_zero` across TLS, QUIC, and
    session tickets; hardened `std.http` client & server against CRLF/NUL/Host
    splitting, response smuggling, header-count desync, leading-WS chunk sizes,
    and O(N²) chunked/receive DoS; added 64-bit SWAR WebSocket masking (`5.88x`,
    `2.66 GB/s`), RFC 6455 §5.5 control/UTF-8 close truncation, and fragment/
    PING flood caps; hardened `std.quic` varint/ACK/token/H3 caps and `std.mail`
    against SMTP smuggling (`CVE-2023-51764`), STARTTLS plaintext injection
    (`CVE-2011-0411`), and IMAP literal injection.
  - *Encodings, Archives, XML & TOML:* replaced branch chains in `std.base64`
    and `std.base32` with 256-byte LUTs and overflow-guarded pre-sized buffers
    (`8.18x` Base64 encode at `2.80 GB/s`, `4.87x` Base64 decode at `1.86 GB/s`,
    `9.10x` Base32 encode at `2.30 GB/s`, `6.21x` Base32 decode at `1.88 GB/s`);
    hardened `std.archive` against ZIP LFH-vs-CD filename polyglots, ZIP64
    extra-field spoofing, O(N log N) overlap zip-bombs, drive-prefixed symlinks,
    and non-atomic extraction collisions while eliminating `ZipWriter`/`TarWriter`
    double-copies (`3.41x` `ZipWriter` at `1.76 GB/s`); added XML writer
    comment/PI/attr breakout protection, DOCTYPE length caps, SWAR scanning
    (`1.41x` stream), and cumulative TOML nesting depth enforcement (`1.27x` parse).
  - *Crypto, PQC, Binary Serialization, Collections & Strings:* added
    non-elidable `@inline(never)` + memory-fence zeroization across Poly1305,
    ChaCha20/XChaCha20-Poly1305, BLAKE3/BLAKE2b/Argon2id, SHA-384/256/HMAC/HKDF,
    AES-128-GCM, Ed25519, ML-DSA-65/87, and `std.zeroize`; fixed Poly1305 `h1`
    carry propagation, a latent BLAKE3 `update_prefix_parallel` double-hash bug,
    NIST SP 800-38D GCM length limits, `std.bin` varint shift & 32-bit width
    bounds, `Deque`/`Builder.reserve` overflow, `EnumSet.clear_bit` toggle bug,
    `sort_u64_pairs` OOM fallback, and `BloomFilter` zero-step/float-loop guards;
    accelerated `std.bin` roundtrip `46.18x`, `percentile_i64` `1.77x`,
    `blake3_xof` `1.45x`, `argon2id` `1.33x`, `blake2b` `1.26x`,
    `btreemap_entries` `1.17x`, and `sha384` `1.08x`.

### Standard library expansion (`std.mem`, `std.math`, `std.simd`, `std.collections`, `std.compress`, `std.path`, `std.strings`)

- **`std.mem`:** unified safe embedded helpers alongside the `replace`
  intrinsic: generic in-place `swap[T]` (works on Copy scalars, structs, CoW
  collections, and move-only `Drop` resources), `align_up`/`align_down`/
  `is_aligned`, `fill_bytes`/`zero_bytes`, `eq_bytes`/`cmp_bytes`, and
  CoW-safe `copy_bytes_slice`.
- **`std.math`:** added `@realtime` hardware-backed bit and integer utilities
  (`popcount_u64`/`u32`, `leading_zeros_u64`, `trailing_zeros_u64`,
  `bswap_u16`/`u32`/`u64`, `bit_reverse_u32`/`u64`, `is_power_of_two`,
  `next_power_of_two`, `prev_power_of_two`, `ilog2_u64`, `ilog10_u64`,
  `isqrt_u64`, binary `gcd_u64`/`gcd_int`, overflow-safe `lcm_u64`,
  `clamp_int`/`u64`/`usize`, overflow-free `midpoint_u64`/`int`, `sign_int`,
  `powi`).
- **`std.simd`:** added `U32x4`, `I64x2`, and 8-lane `F32x8` vector types,
  horizontal reductions (`hmin`/`hmax`/`hprod`/`hand`/`hor`/`hxor`), and bulk
  `f32`/`i32`/`u8` kernels (`u8_popcount` at `29.4 GB/s`, `u8_sad` at
  `2.8 GB/s`).
- **`std.collections`:** added dynamic `BitSet`, adaptive natural merge
  `sort_stable[T]`, zero-alloc 3-way MSD radix `sort_strings` (`2.48x` faster
  than `sort_unstable` on 50k strings), `O(1)` `LruCache[K, V]` /
  `StringLruCache[V]`, and `BloomFilter`.
- **`std.compress`:** added `xxh32`/`xxh32_raw` and a spec-compliant zero-libc
  LZ4 Block & Frame v1.6.x codec (`9.8 GB/s` text block compress, `2.46 GB/s`
  decompress, verified bidirectional `/usr/bin/lz4` interop across all block
  and checksum modes), and lowered slicing-by-8 CRC32/CRC32C threshold to
  `16 B` with 64-bit loads (`8.0x` faster on `32 B` packets; `39.7 GB/s` on
  `4 MiB`).
- **`std.path` & `std.strings`:** added non-backtracking Thompson NFA
  `glob_match` (ReDoS-immune), `file_stem`, `parent`, `components`,
  `relative_to`, `split_once`/`rsplit_once`, `count_substr`, zero-alloc
  `trim_ascii`, and zero-alloc `Builder.append_int`/`append_u64`/
  `append_hex_u64`/`append_json_quoted`.

### CLI tool performance (`ssha256sum`, `sb3sum`, `sjq`, `ssed`, `sgrep`, `packages/records`)

- **`packages/hashcli` (`ssha256sum`, `sb3sum`):** adaptive small-file `read()`
  vs large-file `mmap` hashing with reusable `64 KiB` buffers and shared
  buffered output formatting (`5.79x` faster parallel 1,000-file batch,
  `1.52x` faster single-CPU batch, `@forbid(unsafe)` preserved).
- **`packages/records`, `apps/sjq`, `apps/ssed`:** added zero-copy
  `Reader.open_readonly_input` (`MADV_SEQUENTIAL` + clean fallback) and
  masked 64-bit literal matching in `locate()` — `2.24x` faster `sjq` JSON
  array projection (`3,742 -> 286` minor page faults), `1.11x` faster NDJSON,
  and `1.12x–1.29x` faster `ssed` filter/delete (`2.4x–3.0x` faster than GNU
  `sed`).
- **`apps/sgrep`:** added 1–2 byte DFA first-step `mem_find_pair` filtering in
  `scan_split2_tight`, `mem_find_byte` directory NUL scanning, per-directory
  prefix reuse, and direct buffered `-c` count formatting (`1.11x–1.12x`
  faster regex search with `22%–24%` lower user CPU).
- **`packages/sweat-vcs` (`sgit`):** added session-cached `PackStore` (cached
  `.sidx` buffers + open `.spak` FDs), `O(N)` contiguous-range Merkle tree
  construction, zero-copy OID/UTF-8/index decoding, pre-parsed `.gitignore`
  rules, single-pass Linux `Directory` (`getdents64` + `stat_at_nofollow`)
  walkers, and stat-cache `diff` — accelerating 1,500-file `sgit diff` by
  `100.9x–132.2x` (`381.8 -> 2.89 ms`), `sgit status` by `5.84x–6.35x`,
  `sgit add -A` by `5.78x`, and `sgit worktree status` by `5.39x` while
  keeping `10/10` `@forbid(unsafe)` proved-safe with `0` safety-audit findings.
- **`apps/sawk`, `apps/swc`, `apps/scsv`, `apps/sfd`, `apps/szstd`, `apps/sgzip`, `packages/codeccli`:**
  added compile-time integer AST opcodes and raw-`Reader` predicate/literal
  pre-filtering in `sawk` (`40.0x` on `/500/` log filter, `2.19x–4.87x` on
  field/reduction queries); adaptive ASCII/SIMD UTF-8 `swc -m` (`2.98x`,
  `10.2x` faster than GNU `wc -m`); single-pass SWAR row scanning in `scsv`
  (`1.40x–1.77x`); zero-alloc path streaming and bitwise git-index decode in
  `sfd` (`1.14x–1.80x`); and reusable `ZstdDecoder`, CoW `StreamSink`, and
  `1 MiB` streaming buffers in `szstd`/`sgzip`/`codeccli` (`1.92x–2.71x`
  faster bounded decompression with up to `50%` lower RSS).

### Standard library: SIMD UTF-8/JSON scanning, radix sorting, streaming zlib, and Linux CoW / overlayfs primitives

- **SIMD UTF-8, ASCII, and JSON structural scanning (`std.core`, `std.unicode`, `std.json`):**
  accelerated `core_valid_utf8`, `utf8_char_count`, `String.is_ascii`,
  `String.to_lower`/`to_upper`, `str_width`/`grapheme_count`, `json_quote`,
  and `std.json` string parsing (`jp_str`, `jp_escaped`, `jp_spaces`) using
  AVX2/SSE2 (x86-64), NEON (AArch64), and SIMD128 (WASM32) `mem_find_range`
  and `mem_find_byte2` scans (`15.8x` faster 1 MiB ASCII UTF-8 validation at
  `27.4 us`, `11.7x` faster escaped JSON string parsing, `4.9x` faster UTF-8
  JSON strings, `3.55x` faster 4 KiB `json_quote`, and `0` allocs on empty
  `json_quote`).
- **High-performance LSD radix sorts (`std.collections`):** upgraded
  `sort_ints` to an 8-bit 8-pass zero-branch LSD radix sort with adaptive
  insertion-sort fallback (`<= 64`), single-buffer ping-pong allocation,
  early-exit pass skipping, and MSB sign-bit flip, and added `sort_u64s`,
  `sort_u32s` (4-pass), and `sort_u64_pairs` (key-value `(U64, U64)` radix
  sort for pack indices, graph edges, and postings lists), verified across
  x86-64, AArch64, and WASM32.
- **Prefix-exact zlib decoding (`std.compress`):** added
  `zlib_decompress_prefix` returning `(Bytes, USize)` with exact consumed
  input byte counts for streaming Git Packfile v2 parsing.
- **Kernel CoW & overlay mount primitives (`std.os`, `std.sandbox`):** added
  `std.os.hard_link`, `std.os.clone_file_reflink` (`O_NOFOLLOW` +
  `ioctl(FICLONE)`), `std.sandbox.mount_overlay` (rejecting mount-option
  injection), `std.sandbox.unmount_dir`, and the Linux AArch64 `umount2`
  syscall mapping (`166 -> 39`).

### Native Sweat / TaseOS VCS (`packages/sweat-vcs` & `apps/sgit`)

- Added zero-libc, `@forbid(unsafe)` library [`packages/sweat-vcs`](packages/sweat-vcs/ARCHITECTURE.md)
  and 4-platform SDK binary [`sgit`](apps/sgit/README.md) (68/68 SDK parity
  across Linux x86-64, Linux AArch64, macOS ARM64, and Windows x64, plus
  `sweat-tools` registration).
- Combines a Git-style CLI (`init`, `status [--json]`, `add`, `commit`,
  `log`, `diff`, `branch`, `checkout`/`switch`, `merge`, `verify`) with
  `jj`-style stable Change-IDs, first-class conflict objects, hash-chained
  operation log (`sgit undo`), BLAKE3/Zstd pack store with `O(N)` 256-bucket
  MSD radix `.sidx` indexes and `pread_at` lookups, 256-shard CAS refstore,
  dual Ed25519 + ML-DSA-65 commit signing, Sweat AST declaration-level 3-way
  semantic merge, pure-Sweat GitHub Packfile v2 + Smart HTTP v2 sync,
  100k-agent `sgit serve` hub (PQC capability ACLs, batched AST merge train,
  sealed `.sepk` epochs for `O(1)` pulls), and signed hash-chained TaseOS
  Cortex `TCRX` v1 event streams.

### Lightweight CoW worktrees, compiler `--sgit-worktree`, and `sweat-mcp` (60 tools)

- **Shared-base lightweight worktrees:** one immutable base-tree cache at
  `.sgit/worktrees/_bases/<tree_oid>/` with automatic tiering (`overlayfs`
  when `--mount` is requested and permitted → Linux `FICLONE` reflink on
  Btrfs/XFS → unprivileged hardlink → atomic copy), pure zero-checkout
  overlay worktrees with `.deleted` tombstones, `O(1)` `(st_dev, st_ino)`
  unchanged-file skipping on status/commit, `--checkout auto`, and `--json`
  machine output (`20` full Btrfs `FICLONE` checkouts in ~185 ms).
- **Direct compiler integration:** added `--sgit-worktree NAME` /
  `--sgit-worktree=NAME` across `sweat build`, `check`, `lint`, `test`,
  `run`, `bench`, `fmt`, `fix`, `inspect`, `safety-audit`, `query`, and
  `lock`, plus bash/zsh/fish shell completions.
- **`sweat-mcp` worktree, GPU & evaluation workflows (66 tools):** added
  `sweat_sgit_worktree_list` and `sweat_sgit_worktree_status` (available in
  read-only mode), plus `sweat_sgit_worktree_create`,
  `sweat_sgit_worktree_commit`, and `sweat_sgit_worktree_remove`, optional
  `worktree` targeting on `sweat_check`, `sweat_lint`, `sweat_test`,
  `sweat_build`, and `sweat_gate`, `sweat_gpu_doctor` / `sweat_gpu_reflect`
  (read-only) + `sweat_gpu_render`, `sweat_eval_list` / `sweat_eval_compare`
  (read-only) + `sweat_eval_run`, and companion reporting in
  `sweat_onboarding`.

### Native Sweat GPU layer (`packages/sweat-gpu`, `apps/sgpu`, `spirv-to-sweat --reflect`)

- Added `@forbid(unsafe)` library [`packages/sweat-gpu`](packages/sweat-gpu/README.md)
  and 4-platform SDK binary [`sgpu`](apps/sgpu/README.md) (70/70 SDK parity).
- Zero-dependency SPIR-V 1.0–1.6 binary reflector (`reflect_spirv`,
  `validate_shader_module`, `emit_sweat_bindings`, plus `spirv-to-sweat --reflect`)
  generating typed std140/std430 Sweat structs and zero-alloc byte packers.
- Confined `#import`/`import` GLSL/WGSL shader bundler with cycle/escape
  rejection, BLAKE3 bundle hashing, and reachability-based unused-helper pruning.
- `sweat-motion`-compatible `UniformBlock` & `UniformAnimator` (analytical
  springs + easing curves, `0` heap allocs/sample), deterministic portable
  `MockGpu` with `render-graph` plan caching, push-constant auto-promotion
  (`<= 128 B`), dirty-version uniform upload elision, PNG snapshot diffing,
  and live hardware Vulkan 1.3 headless graphics + compute rendering (`draw_allocs = 0`).

### Native Sweat evaluation framework (`packages/sweat-eval`, `apps/seval`)

- Added `@forbid(unsafe)`, zero-libc library [`packages/sweat-eval`](packages/sweat-eval/README.md)
  and 4-platform SDK binary [`seval`](apps/seval/README.md) with 35
  deterministic checks (direct argv CLI, files/BLAKE3/dirs, strict JSON/TOML,
  HTTP, unified-diff text & PNG pixel-delta snapshots, and 7 Sweat-native
  quality gates: `sweat_check`, `sweat_lint_strict`, `sweat_safety_audit`,
  `sweat_test_leaks`, `sweat_binary_max_bytes`, `sweat_stack_max_bytes`,
  `sweat_allocs_max`).
- Supports DAG `depends_on` wave scheduling with `-j N` parallelism, bounded
  retries/flaky detection, ephemeral `sgit` CoW worktree isolation per trial,
  policy profiles (`local-dev`, `strict-ci`, `release-gate`), run-to-run
  regression comparison (`seval compare`), and 6 report formats (JSON,
  NDJSON, Markdown, JUnit XML, TAP v14, and interactive HTML dashboard).

## Alpha 1.2 · 1.2.4

[Start a project](README.md#quick-start) or [connect a coding agent](https://sweat.sh/docs/#guide/agents).

### Bare-metal, runtime and `std.kms`

- Extended the native zero-external-assembler x86-64 `asm!` encoder with
  `fs:` / `gs:` segment-override memory operands, `rdfsbase` / `rdgsbase` /
  `wrfsbase` / `wrgsbase`, `rdrand` / `rdseed`, all 16 `setcc` conditional
  byte instructions, and `lock`-prefixed atomic memory operations (`xadd`,
  `cmpxchg`, `xchg`, and memory ALU), plus `std.rt.load_u16` / `store_u16`
  across all native and WASM targets (GAP-46).
- Added safe `--forbid-unsafe` VT switching ioctl wrappers in `std.kms`
  (`vt_activate`, `vt_waitactive`, `vt_reldisp`, and `VT_DISALLOW` /
  `VT_RELEASE` / `VT_ACKACQ` constants), closing the final TaseOS language
  gap (GAP-47).

### WebAssembly (`--target wasm32`) codegen & optimizer

- **Zero-spill intrinsics & narrow-scalar evaluation:** eliminated shadow-stack
  spills on scalar intrinsics (`load_u8/16/32/64`, `store_u8/16/32/64`,
  `wrapping_*`/`unchecked_*`/`saturating_*`, `rotl`/`rotr`, `copy_bytes`,
  `mem_count_byte`) and lowered narrow integer ops (`U8`/`I8`/`U16`/`I16`/`U32`/`I32`/`Bool`)
  directly on the Wasm operand stack with full checked-arithmetic traps.
- **Direct `i32` exports, aliasing & bytecode compaction:** added direct `i32`
  parameter tracking and bit-preserving immutable `let` alias forwarding,
  upgraded `rt_mem_count_byte` to a compact `(i32, i32, i32) -> i32` 64 B-unrolled
  batched SIMD128 kernel, and extended `wasm_compact_module` with unused-local
  compaction, dead write-only `i64.extend_i32` / `i32.wrap_i64` prologue
  stripping, first-write zero-initializer elision outside loops, and
  `local.set L; local.get L -> local.tee L` folding.
- **Branchless selection, prefix-store fusion, bitmasks & loops:** added
  equality-chain bitmask lowering (branchless in value/`select` contexts and
  range-guarded in branching `if`/`br_if` contexts), branchless `select` for
  literal-leaf and single-assign void `if`, sound conditional-prefix `store_u8`
  fusion, bottom-tested `for` and trap-free `while` loop inversion with fused
  `br_if` latches, top-level scalar tail fallthrough (omitting trailing
  `return; unreachable`), and sound VRF invalidation/restoration across all
  WASM control-flow constructs (`loop`, `while let`, `for`, `match`, `if`,
  `else`).

### Native x86-64 performance, RSS & regalloc

- Replaced `.rodata` SIMD byte-splat constants with register-synthesized
  `broadcast_byte` (`movd`/`punpcklbw`/`pshufd`), eliminating `.rodata` SIMD
  page faults (`-4 KiB` `RssShmem` on SIMD kernels).
- Added x86-64 `ref` / `inout` struct parameter register promotion (including
  promoted `planes` handling in `emit_sphere_blocks`), relaxed scratch bans on
  drop-free `SF_HAS_FAILS` functions, reserved a `disp8` frame zone ahead of
  large (`>= 256 B`) pinned buffers, emitted 3-op `imul $imm` for checked and
  wrapping multiplies, lowered 64-bit `min=`/`max=` to direct `cmp`/`cmovcc`,
  and removed redundant `len < len` guards in `emit_prefix_scan_skip_preheader`
  while keeping `examples/hello --release --strip` at exact **840 B (x86-64)**
  and **792 B (AArch64)**.

## Alpha 1.2 · 1.2.3

[Start a project](README.md#quick-start) or [connect a coding agent](https://sweat.sh/docs/#guide/agents).

### Language, stdlib and safety

- Added `std.rt.mem_last_diff` (`@realtime`-safe reverse diff intrinsic
  across x86-64 AVX2/SSE2, AArch64 NEON, and WASM32 SIMD128) and safe
  `Bytes.last_diff_suffix` (GAP-45).
- Removed the 2,048-arm `PARSER_MAX_IF_CHAIN` cap and converted remaining
  recursive `NK_EX_IF` spine walkers across the compiler to iterative
  loops, verified to 4,096 arms under a 1 MiB stack across x86-64,
  AArch64, and WASM32 (GAP-08).
- Added immediately-invoked closures (`(fn(...) -> T { ... })()`,
  `(fn(...) expr)()`, and `fn(...) -> T { ... }()`) with untyped
  parameter inference (GAP-32), lexically scoped block-local `use`
  imports (`pub use` rejected with `E0200`, GAP-39), and `const`-index /
  tuple-field disjoint simultaneous call borrows (GAP-26).
- Made `L2219` (`never_return`) allow-by-default (opt-in via `sweat lint`,
  `@warn(never_return)`, or `sweat.json` `"lints": {"never_return": "warn"}`,
  GAP-42).
- Replaced table-based software AES S-box/rcon lookups in `std.pqc` and
  `std.quic` with a straight-line, branchless, table-free 115-gate
  Boyar-Peralta 16-way bitsliced implementation while preserving AES-NI
  and ARMv8 AES dispatch (GAP-41).
- Added safe `--forbid-unsafe` POSIX signal APIs in `std.proc`
  (`sigaction_default`, `sigaction_ignore`, `sigaction_flag`,
  `signal_pending`, `signal_take`, `sigaction_set`, and `SA_*` constants)
  backed by on-demand `rt_sigreturn` and C-to-Sweat ABI trampolines on
  Linux x86-64 and AArch64 (GAP-03).
- Accelerated `std.kms` compositor hot paths with AVX2/SSE2/NEON row
  blend and separable blur intrinsics, persistent lazy Linux futex worker
  pool (`set_worker_threads`), zero-alloc reusable scratch buffers, and
  clip-aware rounded blits (19×–63× speedups on 1042×1238 surfaces,
  GAP-44).

### Native x86-64 optimizer and layout

- **Sound value-range & loop optimizations:** fixed `RangeScan` dead code
  for overloaded byte indexing (`[0, 255]`), widened `residue_max` and
  `RangeScan` to default zero-init locals, ternary `if`, `#s - k`
  underflow, `i + 1` and counted-loop `+= 1` no-overflow proofs, `while`
  positive-divisor/counter proofs activating the zero-`idiv` `(v + k) % i`
  subtract shortcut, `opt_string_scan` `break`/`continue`/`0..(#s - k)`
  bounds elision, and constant-stepped `by 2` pair-bounds fast loops with
  exact checked odd tails.
- **Byte-domain & byte-set SIMD:** added 2-byte adjacent `ByteDomain`
  SSE2 reductions (`D_prev(s[i-1]) && D_cur(s[i])` and left-guarded
  `D_cur(s[i]) && (i == 0 || D_prev(s[i-1]))`), `c in [...]` / `match`
  byte-set membership vectorization, `i == 0` split early-exit SIMD byte
  search, deduplicated RIP-relative `.rodata` `movdqu` byte-splat loads,
  `start_is_zero` specialization, and proven-safe SIMD epilogue overflow
  elision (8×–18× pure-compute speedups on word, capital, vowel, and
  identifier scans).
- **Hot-loop codegen & hot/cold BFS layout:** added direct SIB fixed-array
  compound assignment (`arr[idx] += rhs`), dominated fixed-array
  bounds-check CSE + direct 64-bit `imm32` stores, `R10` spill removal,
  zero-copy `Copy` struct aliasing eliminating dead `xmm15` loop copies,
  frameless tail-jump `match` dispatch, single-bit `test` peepholes,
  block-tail `gen_cond_jcc`, and O(N) BFS call-graph user ordering +
  wave-by-wave Page-0 startup emission (cutting large-binary `VmHWM` peak
  RSS, e.g. `sawk` 600 KiB → 540 KiB, and `suite.swt` from 6 to 5 ELF
  pages / -4 KiB RSS while keeping `examples/hello --strip` at 840 B
  x86-64 and 792 B AArch64).

### `packages/sweat-ui` VROOOM tiled CPU renderer

- Added `sweat_ui.vrooom` (`cpu-vrooom-tiled`, documented in
  `packages/sweat-ui/VROOOM_ARCHITECTURE.md`): a pure, zero-libc Sweat
  tiled out-of-order CPU renderer inspired by Google VROOOM with bounded
  command token slabs and intrusive `BinBlockPool` mid-frame draining,
  configurable 32×32/64×64 8K super-tile scheduling with exclusive
  per-tile ownership, top-down early-opaque occlusion, `FastClearPlane`,
  L1-resident `SuperTileCache`, 128-bit content-addressed cross-frame
  `ScreenTileCache`, and an adaptive futex-backed "join the party"
  multicore worker pool — delivering 0-delta exact SHA-256 parity with
  `cpu-reference`, 0 warm-frame allocations, 0 leaks, and 7× (1T cold) /
  23× (4T cold) / 700×+ (4T cached incremental) speedups on 1280×720
  layered UI dashboards.

## Alpha 1.2 · 1.2.2

[Start a project](README.md#quick-start) or [connect a coding agent](https://sweat.sh/docs/#guide/agents).

### Language and compiler

- `std.sqlite` now implements full SQLite v3007000 WAL read/write with
  memory-mapped 32 KiB `-shm` wal-index regions, dual checksummed
  headers, OFD byte-range locks (bytes 120–128), concurrent snapshot
  readers, `-wal` recovery on torn tails, `ROLLBACK`/`SAVEPOINT`
  support, `PASSIVE`/`FULL`/`RESTART`/`TRUNCATE` checkpoints,
  `wal_autocheckpoint` (default 1000), WAL backup support, and clean
  `WAL` ↔ `DELETE` transitions (GAP-20).
- Pack type parameters (`...Ts`, Phase 1, SPEC 10.3) and template-element
  splices (`(List[Ts]...)`, `(Column[Ts]...)`): one trailing data pack per
  generic struct, enum, or function, represented as a single tuple type
  parameter capped at 32 elements (no value varargs). Supports splicing in
  tuples, generic argument lists, and function parameter lists, pack
  inference with `E0630` `.[T1, T2]` hints, and element-indexed `E0610`
  bound diagnostics with pack-length notes.
- Lossless implicit numeric widening (SPEC 2, 10.1, 12.7): value coercion
  sites (`let`/`var` initializers, assignment RHS, by-value call/method/
  closure arguments including `String.from_int`, `return` and tail
  expressions, tuple/struct/enum/array elements, `if`/`else` and `match`
  arm unification, `static`, and `const` initializers) now widen
  implicitly under the exact same lossless lattice as `as`, lowering in
  place to `std.rt.to_*` (including new `INTR_TO_I16` / `std.rt.to_i16`
  for `I8`/`U8` to `I16` on x86-64, AArch64, and WASM). `ref`/`inout`
  parameters, generic type arguments, trait/impl matching, and lossy
  conversions remain strict (`E0601`/`E0602`). Added `to_string(self) ->
  String` on `Int`, `I8`, `I16`, `I32`, `U8`, `U16`, `U32`, `U64`,
  `USize`, and `ISize`.
- Raised the linear `if`/`else if` chain cap (`PARSER_MAX_IF_CHAIN`) from
  512 to 2048 arms and converted recursive `NK_EX_IF` spine walkers across
  the compiler to iterative loops.
- Simultaneous call borrows now treat distinct non-overflowing integer
  literal indices (such as `inout xs[0]` and `inout xs[1]`, or
  `inout xs[0]` and `ref xs[1]`) as disjoint while keeping whole-vs-part
  and non-literal index overlaps rejected with `E1040`; `E1040` notes now
  suggest copy-out locals, `xs.with(i, ...)`, or
  `with_disjoint_mut`/`with_disjoint_pair`.
- Block-scoped `defer <stmt>` (SPEC 12.8, E0652): runs synchronously in
  LIFO order before each scope's drops on fallthrough, `return`, `fail`,
  `?`, `break`, `continue`, and effect aborts across ELF x86-64, ELF
  AArch64, and WASM32 (zero runtime cost when unused; Mach-O/PE reject
  with E1401). Does not run on panic. **Breaking:** `defer` is now a
  hard keyword (renaming any `let defer` / `var defer` binding is
  required).
- Lossless-only `as` casts (`expr as Type`, SPEC 12.7): widening
  integer casts, exact int-to-float conversions, and `F32` to `F64`
  compile; lossy pairs are `E0602` with the range-test plus
  `std.rt.to_*` remedy. Casts in patterns and field names stay
  `E0200`, and a cast in a `with` head must be parenthesized.
- Per-function machine-code cache replay now has full parity across
  x86-64 ELF, AArch64 ELF, Mach-O ARM64, and PE x64 (`--incremental`
  produces byte-identical binaries to `--no-cache`, cutting 1-line UI
  rebuilds to 0.40–0.57 s).
- Wasm32 L1–L4 speed & size optimizations (`--release` / opt-enabled,
  100% trap-preserving):
  - Module-level reachability compaction (`wasm_compact_module` in
    `wasm.swt`) strips unreachable runtime helpers, fully inlined
    functions, and unused tables/globals/data segments (shrinking a
    minimal exported `add` module from 3,692 B to 102 B, `try/julia.wasm`
    from 4,034 B to 247 B, and a full bitboard chess rules perft module
    from 34,993 B to 14,889 B).
  - Promoted eligible scalar locals and all non-captured `ref`/`inout`
    pointer parameters to real Wasm locals with direct stack arguments,
    constant struct-field and array-index offset folding directly into
    Wasm `memop` immediates, fast same-place RMW and inline small-struct
    copies, and 64-byte unrolled SIMD128 `rt_bzero`.
  - Zero-frame shadow-stack prologue/epilogue elision for leaf/promoted
    functions (plus single-check 16-byte aligned prologues for framed
    functions) and direct `i32` condition lowering (`w_gen_cond_i32`).
  - Expanded Wasm auto-inlining (`w_try_inline_call`) to normal small
    and single-caller functions, `impl` methods, `ref`/`inout` params
    (zero-copy pointer aliasing), immutable non-drop aggregate params,
    and early `return` via typed Wasm `block` + `br`, with exact peak
    dynamic-local recycling and caller-to-callee range-fact propagation.
  - Scoped sound value-range, bitwise-mask, non-zero, diverging-`if`,
    `if`/`else` join, and dominating post-check proof propagation on
    Wasm32 (eliding provably safe overflow, underflow, shift, narrow
    wrap, and fixed-array bounds checks while preserving all traps),
    lifting `@forbid(unsafe)` chess rules perft throughput >3x to
    ~220M–256M moves/s in V8.
- Added `packages/ecs`: a sparse-set Entity Component System built on
  Phase 1 pack queries (`Query[...Ts: Component]`) with `@forbid(unsafe)`
  public modules, zero steady-state allocations, deterministic
  `packages/simulation` model tests, and native x86-64 / wasm32
  benchmarks.
- Sweat-UI Wave 1 optimizations and Coffee benchmark harness: default
  widget caching, dirty-rect culling and zero-copy SIMD `swap_rb` SHM
  upload with `wl_surface_damage_buffer` / Cocoa / Win32 dirty-rect
  present, 0 Hz blocking idle wakeups, O(N) paint damage, cached text
  ellipsis, and gap-buffer text editing.
- `sweat fmt` now writes a space after the colon in field and
  parameter declarations (`num:Wide` becomes `num: Wide`). This is a
  one-time reformat for existing sources (tase-calc's 3,623-line
  reformat is typical): run `sweat fmt` once and commit the result.
  There is no `--fmt-profile` compatibility mode.

## Alpha 1.2 · 1.2.1

[Start a project](README.md#quick-start) or [connect a coding agent](https://sweat.sh/docs/#guide/agents).

### Language and compiler

- Range proofs no longer let internal candidate-term walks veto
  program-point proofs, restoring overflow-check elision on
  cross-accumulator terms in counted loops.

### Testing

- Plain `sweat test` runs now auto-discover simulation models in
  packages declaring a `simulation` dependency and check them under
  bounded budgets (BFS 10,000 states / depth 32, runner 16 runs),
  reporting a distinct `bounded` status when the budget is exhausted
  and failing with the shortest counterexample on invariant or
  deadlock failures. `--no-simulate` opts out; `--sim-max-*` overrides
  budgets; exhaustive checks stay explicit via `--simulate`.

## Alpha 1.2 · 1.2.0

[Start a project](README.md#quick-start) or [connect a coding agent](https://sweat.sh/docs/#guide/agents).

### Language and compiler

- New runtime scan intrinsics (`mem_count_words`, `mem_delim_project2`,
  `mem_index_lines`, `mem_msd_reload`, `mem_gather_lines`) back the fast
  paths in `swc`, `scsv` and the `records` sort. The AVX2 paths are
  CPU-guarded with scalar fallbacks on every target.
- HTTP/3 connections pipeline up to 128 queued streams per connection
  with replenished stream slots and dynamic QPACK header compression.
  See [HTTP/3](docs/HTTP3.md).
- `std.compress` decoders are reusable across members and frames, and
  mapped-file SHA-256 primes descriptor readahead before hashing.

### CLI tools

- Fourteen new tools (55 Linux tools, 67 SDK commands): `sbase`,
  `sbat`, `senv`, `sfzf`, `shex`, `sjwt`, `sloc`, `smd`, `sproto`,
  `ssd`, `ssqlite`, `sterm`, `stoml` and `sweat-tools`.
- Streaming, SIMD, radix and parallel fast paths across `sgrep`,
  `sjq`, `sawk`, `ssort`, `swc`, `ssed`, `scsv`, `sdiff`, `star`,
  `sfd`, `sdu` and the hash tools. Against Blood 0.0.19 on the
  published CLI suite (24 workloads, 26 comparisons, plus three
  supplemental regex workloads), Sweat medians win all 27 local
  races with byte-identical outputs. See
  [Blood comparison](docs/BLOOD_COMPARISON.md).
- `sdiff` accepts GNU-style `--label`; `star -v` lists to stderr so
  stdout archives stay valid; `sterm` resolves child commands
  through `PATH`; `sjq -e` reports the last projected value.

### Fixes

- Pre-AVX2 x86-64 hosts no longer execute AVX2 instructions in the
  line-index and gather helpers.
- `--sanitize`/`--race` builds no longer mis-check the MSD reload
  and gather intrinsics.
- `sgrep` retries later literal occurrences in suffix-first split
  searches, and reports walked entries raced with non-regular
  replacements instead of treating them as empty.
- Walk and records error messages print real errno values.

## Alpha 1.1 · 1.1.7

[Start a project](README.md#quick-start) or [connect a coding agent](https://sweat.sh/docs/#guide/agents).

### Language and compiler

- Use [`simd for`, `par for` and `par simd for`](docs/PAR_FOR.md)
  for independent fixed-array loops. The compiler checks each loop
  and reports `E0661` when it cannot prove independence. Eligible Linux
  x86-64 `F32` loops use masked SIMD and up to four CPU threads.

- `build --target wasm32 --wasm-exports NAME,...` selects the functions
  exposed to the host. The compiler preserves their dependencies, memory
  and any WASI entry point. See [WebAssembly exports](docs/WASM_EXPORTS.md).
- Borrowed arguments remember their checked indices and form addresses after
  operand evaluation. Calls can borrow distinct stored fields through a list
  element. Dynamic trait views require `ref self` and obey lexical lifetimes.
- `std.mem.replace` exchanges an owned field or element. Structural equality
  compares arrays, tuples, boxes and options in order. Moves, early exits
  and inlined calls preserve cleanup for zero-sized resources.
- Context resolves more `Option`, `Result`, list and tuple expressions.
  Added tuple projections, named pattern shorthand, refutable `let … else`,
  fixed-array `.len()`, `String +=`, `Result.ok()` and eager `unwrap_or`.
  Added hex escapes, separated integer suffixes and qualified module paths.
- Segmented syntax storage and per-run dependency reuse reduce memory and
  repeated work on large builds. `--progress` reports phases on stderr,
  with bounded counted `codegen` progress inside large native builds.
  Long linear conditionals support 512 arms. Inferred aggregate layouts
  exceeding the size limit now produce a diagnostic.
- Improved checked reductions, byte searches and distance calculations,
  register returns, allocation tracking and branch-local stack reuse.
  Added proof checks and differential tests for optimized paths and traps.
- `--opt-notes` locates emitted native subscript checks. `sweat_bit_audit`
  reports them separately from applied and declined optimizations.
  `guard-proof` notes now explain each retained or elided subscript
  check with its buffer, index, guard and invalidation reason.
- The native backends reuse an immutable buffer's length guard for matching
  reads — including fixed-array lengths, `&&` value position and
  stable-index `while` guards — and carry a proven bound across a
  direct call to a private read-only helper when every call site is
  guarded. They can also construct [fixed-size
  results](docs/FRESH_RESULTS.md) in the caller's buffer. Uncertain
  cases keep the original checks and copies.
- A byte read bound to a `let`/`var` name (including the element binding
  synthesized for direct byte iteration) now proves its `0..255` range for
  later fixed-array subscripts in the same block on x86-64, removing
  redundant per-iteration bounds branches in byte-indexed table loops.
  `--no-opt` keeps every check.
- Generic code can use `@element_type(A)` and `@len_of(A)` to derive a new
  fixed array from `A`. Array lengths must be integer constants. A direct
  `[Option.none; N]` can initialize slots for move-only values.
- `std.core.with_disjoint_mut` runs a callback on two checked, disjoint
  mutable subranges of one `List`: adjacent and empty ranges succeed,
  overlapping, reversed, out-of-bounds and overflowing ranges return
  `false` without calling back, and a callback that changes a subrange
  length rejects the write-back. `std.core.ranges_disjoint` exposes the
  same overflow-safe predicate.
- `std.core.with_disjoint_pair` provides relative, checked reads and
  writes on the same two ranges. The pure callback receives a move-only
  `DisjointPair[T]`. A uniquely held list needs no copy. Shared lists
  copy their storage on the first write, preserving other readers' values.
- `sweat test --report-alloc-sites` attributes requested bytes, list
  copies and live capacity to source locations on Linux, with a bounded
  site table, an explicit unknown bucket and exposed truncation.
  `std.rt.alloc_scope_begin/end` budget one warmed operation inside a
  test, including joined worker work, and report overruns at their
  source. Ordinary builds are unchanged. See
  [TEST_ALLOCATIONS.md](docs/TEST_ALLOCATIONS.md).

### Standard library

- [Parallel map](docs/PARALLEL_MAP.md) returns results in index order.
  Optimized builds can spread independent, trap-free computations across
  workers. The serial fallback preserves the first failing index.
- [Linux fibers](packages/fibers/README.md) share an epoll instance for
  socket, timer, mailbox and blocking-worker waits. Groups support
  deadlines and cooperative cancellation. Nested tasks retain their
  active scope when switching stacks.
- [Duplex audio](docs/AUDIO_PERFORMANCE.md) uses preallocated queues
  between capture, real-time processing and playback. The bridge records
  overruns and pads missing input with silence.
- [HTTP/3](docs/HTTP3.md) clients and servers can opt into bounded dynamic
  QPACK. Static compression remains the default. Both encoders mark
  authorization and cookie fields as never indexed.
- Extended Linux Landlock, seccomp, namespace and resource controls. Added
  typed VT/DRM calls, uevents, descriptor-relative files, durable replacement,
  move-only buffered file output and guarded thread stacks.
- `std.thread.SizedThread[T]` returns an owned generic result from a
  guarded, sized thread. Its consuming `join` moves the result exactly
  once (resource results included; `join_io` for results whose Drop
  performs I/O), with the same typed `EINVAL`/`ENOMEM` spawn failures as
  the `Int` sized spawns. Dropping an unjoined handle joins the worker
  and drops the pending result once, reclaiming the stack mapping.
- Added descriptor-based process replacement, credential and signal setup,
  process groups, nonblocking child output, UDP peer replies and clock APIs.
- Added streaming SHA-256 and BLAKE3 ranges, ML-DSA-65 and Ed25519 client
  authentication for verified TLS and QUIC connections. Socket aliases now
  share close state across active operations and protocol upgrades.
- On Linux x86-64, `--features openssl-p256 --link-c -lcrypto` enables
  OpenSSL 3 P-256 client identities for verified TLS and QUIC. The default
  Ed25519 path remains zero-libc.
- `std.pqc.dual_sign_ed25519_mldsa65` returns two separate signatures over
  the same message. Verification requires both. Applications must bind the
  public keys to one identity and supply the protocol context in the message.
- `std.pqc.mldsa65_signing_keygen()` returns a move-only key with a private
  signing buffer. `clear()` and drop wipe that buffer.
- SQLite rejects WAL enablement with `DbError`. Check for DELETE mode before
  writing a file. Existing WAL databases have limited read support.
- Added ordered maps, JSON source spans and decimal conversion, bounded
  regex captures and capture-template replacement, special math
  functions, binary codecs, PDF transparency and rotated text.
- `std.collections.FixedStack[[T; N]]` and `FixedDeque[[T; N]]` store up to
  `N` values inline. A failed push can return ownership to the caller.
- `std.collections.FixedList[[T; N]]` stores values inline in index order
  for focus paths, command batches and layout children. `insert_at` and
  `remove_at` shift by move, a refused insertion returns the original
  value, and the container allocates nothing.
- `std.collections.EnumSet[E, [U64; W]]` tracks enum variants by dense
  ordinal through an `EnumOrdinal` impl, for modifiers, capabilities and
  invalidation flags. `from_words` rejects unknown bits at a wire
  boundary, and iteration is ascending across word boundaries.
- `packages/pool` moves move-only payloads without copying:
  `insert_or_return` preserves a resource on refusal, and
  `take`/`is_out`/`restore_or_return` give scoped access while removal,
  clearing and pool shutdown drop each live value exactly once.
- [ReplayFs](docs/STORAGE_REPLAY.md) simulates short writes, failed file
  and directory syncs, publication errors and restarts in `std.caps`.
- [Environment and Console](docs/PROCESS_CAPS.md) support real and test
  handlers. [Scoped scratch storage](docs/SCOPED_SCRATCH.md) bounds parser
  buffers and invalidates outstanding views on rollback and reset.
- [Sweat UI](packages/sweat-ui/README.md) adds a typed message loop,
  headless scripts, semantic snapshots and focus and layout checks.
  `sweat_ui.router` routes native and scripted events through one bounded
  ordered queue with modifiers, repeat, committed-text handling, capture
  cancellation, modal focus scopes and scoped shortcuts; `std.gui` events
  carry `mods`, `repeat_key` and `text`.
- Sweat UI gains a Linux Wayland CPU window
  ([`desktop`](packages/sweat-ui/DESKTOP.md)) beside the headless
  `UiApp`: nonblocking event polling, dedicated reusable `wl_shm`
  buffers released only by the compositor, keyboard text and pointer
  translation, bounded compositor-configured key repeat, and configure,
  fullscreen and output-scale handling,
  verified under an isolated nested sway.
- Desktop controls distinguish primary, right and middle clicks.
  [Linux file dialogs](packages/sweat-ui/FILE_DIALOG.md) use the desktop
  portal. Plugins can borrow [native window handles](packages/sweat-ui/NATIVE_WINDOW.md).
  The settings example accepts assistive actions over AT-SPI2.
  Reopening a dialog retires its old control paths. Settings rechecks
  queued actions against the current snapshot before each change.
  Accessibility publishers invalidate stale requests when metadata
  becomes ambiguous and clear slider values when marked secret.
- The Windows desktop runtime adapts `fn_addr` callbacks to the Win64
  calling convention, including mixed floating-point and integer arguments.
  On macOS, publishing accessibility values no longer queues edits.
  Retired AppKit elements lose access to the action queue.
- The [Orca integration test](tests/test_ui_orca.py) checks focus,
  modal editing and the spoken save confirmation. [Live IME tests](tests/test_ui_live_ime.py)
  exercise Korean, Chinese and Japanese input through Fcitx5 on Wayland.
- [Sweat Studio](examples/ui-studio/README.md) shows a keyboard-driven
  command palette, shortcut recording, animated keycaps and switches,
  status and permission rows, and two-step confirmation. Run it in a
  Wayland window or render individual screens to PNG and semantic JSON.
- `UiApp.set_frame_cache(true)` enables [CPU frame reuse](packages/sweat-ui/CACHE.md).
  The settings example uses incremental rendering by default and accepts
  `--no-frame-cache` for full redraws. Input and hit testing run every frame.
  For rebuilt layout trees, `UiApp.compute_layout(root, scale)` validates
  child links before computing geometry and reuses unchanged subtrees
  when caching is enabled.
- The Wayland settings example supports Ctrl+C, Ctrl+X and Ctrl+V.
  It discards late clipboard replies after focus or document changes.
- The Linux terminal retains bracketed paste across poll timeouts.
  It delivers one sanitized prefix for oversized input and discards
  the rest through the closing delimiter, including any control keys.

### Developer and agent tools

- `sjq` can project compact records containing booleans and nulls without
  parsing each record into a tree. `sawk` can batch comparisons joined
  by `&&`, including record numbers and numeric fields. `sgrep`, `ssed`,
  `ssort`, `sdiff`, `scsv`, `swc`, `star`, `sfd`, `sdu`, `sb3sum` and
  `ssha256sum` add streaming, SIMD, radix and parallel fast paths. The
  [CLI comparison](tests/cli_comparison/README.md) checks 20 commands
  against independent reference programs on six reproducible inputs.
- Added 14 standalone zero-libc CLI tools to the SDK (67 commands total across
  all four hosts): `sbat`, `sfzf`, `sloc`, `ssd`, `smd`, `sproto`, `stoml`,
  `ssqlite`, `sterm`, `sweat-tools`, `senv`, `shex`, `sbase` and `sjwt`.
- `std.quic` adds bounded stream-slot recycling with RFC 9000 `MAX_STREAMS` /
  `MAX_DATA` replenishment and pipelined multi-stream QUIC frame coalescing
  (`send_request_async`, `queue_response`, `flush`, `poll_requests`,
  `poll_responses`). `std.compress` adds reusable `ZstdDecoder` and
  `gzip_decompress_into`, and `std.pqc` adds mapped file hashing
  (`sha256_file_mapped`, `blake3_file_mapped`).

- The [property package](packages/property/README.md) generates bounded
  inputs and shrinks failing cases into replayable records. `sweat test`
  failure reports now lift an announced record into a bounded replay token
  binding test identity, generator, seed, choices and the selected-test
  schedule; `sweat test --replay TOKEN` and MCP `sweat_test` `replay`
  re-run only that test in a clean process, rejecting stale schedules,
  identities and generators before or during replay.
- [Simulation](packages/simulation/README.md) adds virtual timers, starvation
  checks and bounded FIFO history searches.
- [Service testing](packages/simulation/SERVICE_TESTING.md) adds an isolated
  clock/file/environment/console/network fixture with dependency-checked
  setup and reverse-order teardown, a bounded scripted transport fake with
  virtual-clock timeout, retry and cancellation plus a real loopback
  comparison, and CAS-register and bounded key/value history checkers whose
  JSON distinguishes exhaustive, bound-reached and sampled coverage.
- On Linux, the CLI and MCP can [measure and limit](docs/TEST_ALLOCATIONS.md)
  requested bytes, peak live payload capacity and runtime list copies.
- [Dependency review](docs/DEPENDENCY_AUDIT.md) checks transitive native
  capabilities against grants, explains each required effect with its call
  site in the CLI and the new `sweat_audit` MCP tool, and verifies the final
  linker inputs recorded by `sweat build --link-receipt`. An undeclared
  linked object, hash mismatch, missing required receipt or unresolved
  dynamic load prevents a complete approval; grants and receipts remain
  evidence, not authentication. The [evidence checker](docs/EVIDENCE.md)
  detects stale reports after a compiler, input or executable changes.
- The compiler checks [cache links](docs/COMPACT_LINKS.md) before reuse.
- `SWEAT_CACHE_TRACE=1 sweat test --affected` explains why a test was
  selected, including the changed definition when available.
- The standalone MCP server has 55 tools and five resources. Start with
  `sweat_onboarding` and use `sweat_read` for revision-checked edits. Added
  `--call`, structured compiler results and explicit compiler pin diagnostics.
- `sweat query impact` and `sweat_impact` report whether the symbol matched
  and whether the indexed caller list is complete or truncated.
- `fmt` accepts multiple paths and spaces plain short declarations around `=`.
  `test --workspace -p` selects one member. On Linux, workspace links require
  explicit trusted roots. Links inside source trees are rejected.
- Test reports include allocation budgets and assertion values. The generated
  agent reference includes `std.rt`, `std.mem` and 19 verified recipes.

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
