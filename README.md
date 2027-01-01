# Sweat

**An AI-first, human-readable, zero-libc native systems language.**

**Alpha 1.3 · 1.3.2.** [Build your first program](#quick-start) ·
[Connect a coding agent](tools/sweat-mcp/README.md#set-up-the-standalone-server) ·
[Target support](compiler/README.md#choosing-a-target) · [Changes](CHANGELOG.md) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

[Website (`sweat.sh`)](https://sweat.sh) · [Searchable Docs](https://sweat.sh/docs/) · [Language Spec](SPEC.md) · [AI Agent Reference](AGENTS.md) · [Examples](examples/) · [License (MIT)](LICENSE) · [Unicode data license](LICENSE-UNICODE.txt) · [Trademarks](TRADEMARK.md)

---

## Quick Start

[Download and verify the signed SDK](https://sweat.sh/downloads/) for Linux,
macOS on Apple silicon or Windows x64, or [build from source](#build-from-source).
Use the documentation bundled with the version shown by `sweat --version`.

From the extracted SDK on Linux or macOS, create a command-line program:

```sh
./bin/sweat --version
./bin/sweat init reports --template cli
./bin/sweat check reports
./bin/sweat test reports
./bin/sweat build reports --release --strip -o reports-cli
./reports-cli 3
```

The program prints `14`: 1² + 2² + 3². Open `reports/src/main.swt` to
explore the function and its two tests. The template forbids `unsafe`
and rejects discarded results marked `must_use`.

[Windows PowerShell commands](docs/DESKTOP.md#windows-x64) ·
[Linux installation](docs/PREVIEW.md) · [Project templates](docs/TEMPLATES.md) ·
[SDK commands](tools/README.md#sdk-command-index)

For a coding agent, point your MCP client at the absolute path to
`bin/sweat-mcp` (`bin/sweat-mcp.exe` on Windows) and start it in a trusted
project. Call `sweat_onboarding` with `{}` first. The [agent quick start](tools/sweat-mcp/README.md#set-up-the-standalone-server)
includes a configuration example and a check you can run without a client.

### One input, several operations

In Sweat 1.3.2, `dispatch` selects one operation by integer key. This example
counts rising readings, finds the position of the first maximum, or totals
the readings. Save it as `readings.swt` and run `sweat run readings.swt`.

```sweat
module readings
use std.io (println)
use std.rt (to_int)

dispatch measure(key, ref readings: [Int; 4]) {
  each i, [previous, value, _] = readings
  span tail = 1..#readings
  0 count tail:value>previous
  1 to_int(argmax(0usize):value)
  2 sum:value
  _ -1
}

fn main() io {
  let samples = [5, 8, 8, 6]
  for key in 0..3 { println("{measure(key, samples)}") }
}
```

The output is `1`, `1`, `27` on separate lines. `tail` starts at position
one, so `previous` is always in bounds. `argmax` keeps the first tie.
See [reductions and searches](SPEC.md#124-reductions-searches-and-quantifiers)
for checked arithmetic, early exits and empty inputs.

## How Sweat works

Sweat is a self-hosted native compiler ([verified Sweat seed](bootstrap/README.md) → `stage1` → `stage2 == stage3` SHA-256 fixpoint) with **no LLVM**, **no libc by default**, and **no external linker by default**. Its native backends implement register allocation and SIMD. The stripped x86-64 hello example is 840 bytes. Run `make bench-rust` to compare the six benchmark kernels with Rust on your machine.

| Property | Sweat |
|---|---|
| **Zero-libc native binaries** | Static PIE (`ET_DYN`, `0 PT_INTERP`, `0 RWX`, NX stack) — **840 B** x86-64 / **792 B** AArch64 `hello` |
| **Deterministic memory safety** | Ownership, borrow/alias checking, checked arithmetic & bounds traps, deterministic RC/CoW/RAII `Drop` (zero GC pauses) |
| **Explicit effects & guardrails** | `io`, `async`, `unsafe`, `fails`, user-defined algebraic effects, `@forbid(unsafe)`, `@deny(unused_must_use)` |
| **Native speed (no LLVM)** | Linear-scan regalloc, SROA, LICM, escape promotion, AVX-512F / AVX2+FMA / NEON SIMD, AES-NI + PCLMULQDQ |
| **Built for humans & AI** | `sweat check --json/--sarif`, `sweat lint`, `sweat fix`, `sweat watch`, `sweat expand`/`asm`/`bloat`, `sweat inspect`, `sweat explain`, `sweat doc`, `sweat doctor`, built-in LSP + MCP + searchable standard library dictionary |

---

## Syntax at a Glance

```sweat
use std.pqc (sha512)

error EmptyInput

@derive(Eq, Hash, Json, Debug)
struct Job {
  name: String = "default"
  payload: String = ""

  fn label -> String { self.name }

  fn digest fails EmptyInput -> String {
    requires !self.name.is_empty
    if self.payload.is_empty { fail EmptyInput }
    let tag = self.name[..4]
    "{tag}:{sha512(self.payload)}"
  }
}

fn worker(ch: Channel[String], job: Job) async {
  let line = job.digest() else "{job.name}:empty"
  ch.send(line)
}

fn main() async io {
  let job = Job(name: "config", payload: r"sweat\raw")
  print("job={job.label()} json={job.to_json()}")

  let ch = Channel[String](4)
  scope {
    spawn worker(ch, job)
    if let result = ch.recv() {
      print(result)
    }
  }
}
```

---

## Build from source

Each full SDK includes the source tree, offline reference, examples, tests
and 43 offline packages. The [public repository](https://github.com/taserob/sweat-lang/releases)
has one source snapshot per signed release.

From a trusted source checkout on x86-64 Linux, install GNU Make,
coreutils, xz and cmp. Read the [seed trust model](bootstrap/README.md)
before building. The compiler builds offline.

```sh
make bootstrap
./build/sweat-stage2 --version
./build/sweat-stage2 build examples/hello --release --strip -o build/hello
./build/hello
```

The last command prints `Hello, world!`. To create the `reports` project in
this checkout, use `./build/sweat-stage2` in place of `./bin/sweat` in the
quick start. The root `./sweat` executable is the pinned bootstrap seed.

### Install for your user

Run `make install` to install the stripped compiler as
`$HOME/.local/bin/sweat`. This replaces the file at that path. Add
`$HOME/.local/bin` to your PATH if needed. Override `PREFIX` for a different
destination. To try an isolated copy instead, run `make check-preview` and
follow the [archive guide](docs/PREVIEW.md). See the [local release checklist
and roadmap](docs/RELEASE.md) for prerequisites and verification.

Linux preview archives contain a reversible `bin/sweat-install` command
and [43 packages for offline use](packages/README.md). Linux ARM64 is
experimental. CI runs the SDK on native ARM64 and checks the compiler
rebuild under QEMU. See [release readiness](docs/READINESS.md)
for the limits of the current validation.

Run `./build/sweat-stage2 init --list-templates` to see the project templates.

Build all 57 [native Linux command-line tools](apps/README.md) with
`make cli-tools`. The executables go into `build/`. The
[command index](apps/ROADMAP.md) includes examples for 32 pipeline,
filesystem, data and process utilities, alongside `sgrep`, `sfd`, `sdu`,
`sjq`, `sawk`, `swc`, `scat`, [sprof](apps/sprof/README.md) and
[sapi](apps/sapi/README.md). Run `make test-cli-tools` for local
differential, error handling and streaming checks.

Build [spack](apps/spack/README.md) separately with `make spack`. It turns
Linux binaries and Dockerfile build contexts into OCI images.

### Mobile targets

[The iOS guide](docs/IOS.md) shows how to link an ARM64 library or an
iOS 17 I/O worker into an Xcode target for a device or Apple Silicon
simulator. The app calls `sweat_mobile_main` on its own worker thread.

For an Android worker, build a static PIE with 16 KiB load segments:

```sh
./build/sweat-stage2 build examples/hello --target aarch64-linux-android --release --strip -o build/hello-arm64
./build/sweat-stage2 build examples/hello --target x86_64-linux-android --release --strip -o build/hello-x64
```

`SWEAT_ANDROID=1` also selects this layout with `aarch64-linux` or
`x86_64-linux`. Both forms set `@cfg(target_os = "linux")` and
`@cfg(target_env = "android")`. Standard library polling uses `ppoll`
on both architectures. These executables use the internal linker and
run as separate processes. The app handles packaging and launch.

### Project tools and compile-time programming

[Development workflows](docs/DEVELOPMENT_WORKFLOWS.md) covers compiler
pins, bundled skills, typed HTML and SQL generation, and live function
replacement. [Compile-time programming](docs/METAPROGRAMMING.md) includes
declaration reflection, embedded assets, struct updates and `@dump`.

### Developer workflow, profiling and diagnostics

Sweat ships a complete, batteries-included CLI toolchain inside one zero-libc binary:

- **Everyday workflow:** `sweat check`/`lint` (`--color`, `--sarif`, `--json`), `sweat fix`, `sweat fmt` (`--diff`, `--stdin`), `sweat watch`, `sweat clean`, `sweat doctor`, `sweat completions <bash|zsh|fish>`, and interactive `sweat repl` (raw-mode editing, history, `:doc`, `:time`, `:vars`).
- **Inspection & docs:** `sweat expand` (`@derive`/macro/comptime dump), `sweat asm`, `sweat bloat`, `sweat inspect --json`, `sweat doc` (HTML with offline search index + Markdown), `sweat test --doc` (executable doctests), `sweat safety-audit`, [API and contract snapshots](docs/DEVELOPMENT_WORKFLOWS.md#check-public-contracts), and [stack budgets](docs/STACK_DEPTH.md).
- **Package lifecycle:** `sweat init`, `add`, `remove`, `update`, `fetch`/`install`, `tree`, `outdated`, `vendor`, `lock --workspace`, `pack` (`.tar.gz`/`.tar.zst`/`.swpkg`), `keygen`/`sign`/`verify`, `publish`, `resolve`, and `audit` (OSV/JSON feeds).
- **Testing, profiling & security:** `sweat test` (`-j N` parallel, `--timeout-ms`, `--format junit|tap`, `@ignore`/`@should_panic`, `--coverage-html`/`--coverage-min`, `--affected`, [`--max-allocs`](docs/TEST_ALLOCATIONS.md)), `sweat bench` (`--save-baseline`/`--baseline`), `sweat profile --diff`/`--merge` + `make studio` ([Sweat Studio](docs/PROFILING.md)) + `--pgo`, [race checks](docs/RACE.md), [memory checks + LSan](docs/SANITIZE.md), coverage-guided [fuzz tests](docs/FUZZING.md), [stress tests](docs/STRESS.md), and [`sweat security`](docs/SECURITY_TESTING.md).
- **Codegen & editors:** `sweat bindgen` (`-I`, `-D`, `#ifdef`, `#pragma pack`, bitfields, `--target`), `sweat wl-scan` (`--client`/`--server`/`--both`), `sweat cas`/`wt`/`merge` (`cas log`, `--write-conflicts`), plus VS Code, GDB, LLDB, and Tree-sitter integrations under [`editors/`](editors/).

### Interactive charts

Run `make analytics` and open `build/analytics.html` to explore a workload
comparison. [Sweat Charts](packages/charts/README.md) also accepts
[custom business data](examples/analytics/README.md) and exports standalone
HTML reports with bar and line views, filters and sortable tables.
Drag the row and legend handles to reorder the chart, table and CSV.
The [chart input package](packages/chart-input/README.md) reads CSV, TSV,
JSON, NDJSON, Arrow, Parquet and local PostgreSQL queries.
Sweat computes the summaries and builds the document. Its browser adapter
emits the interaction script for offline use. For a printable report
without scripts, call `Dashboard.static_html()` or run
`build/analytics --static examples/analytics/orders.json > build/orders.html`.

[DataFrames](packages/dataframe/README.md) connect typed CSV, Arrow and
[Parquet](packages/dataframe/PARQUET.md) data to chart summaries. Use
[joins and time windows](packages/dataframe/OPERATIONS.md) for streaming
analysis and [BigInt and Decimal](packages/numeric/README.md) for exact arithmetic. See [service telemetry and jobs](packages/service/README.md),
[Redis connection pools and prepared batches](packages/redis/README.md)
and [PostgreSQL pools and migrations](packages/postgres/README.md).

### Concurrency and performance

Use [Linux fibers](packages/fibers/README.md) to suspend tasks on sockets,
timers and mailboxes. For independent fixed-array work, [`simd for`,
`par for` and `par simd for`](docs/PAR_FOR.md) let the compiler check
iteration independence and accelerate eligible `F32` loops on Linux x86-64.

Join [nested tasks](docs/NESTED_POOL.md) within a bounded pool,
explore thread schedules with [concurrency checks](packages/concurrency-check/README.md),
tune parallel work with the [adaptive pipeline](examples/adaptive-pipeline/README.md),
and measure CPU-specific [dispatch](packages/dispatch/README.md) and
[Vulkan frame timing](examples/vk-triangle/README.md). For file workloads,
try [batched io_uring transfers](packages/uring/README.md). For frame workloads,
schedule passes with the [render graph](packages/render-graph/README.md)
and [reload signed shaders](packages/shader-reload/README.md) at frame boundaries.

Run `make test-performance` for correctness checks and `make bench-workloads`
for repeated, checksum-verified measurements. The [performance guide](docs/PERFORMANCE.md)
covers task scheduling, [bounded pipelines](packages/pipeline/README.md),
[reusable storage](packages/pool/README.md), [buffered and vectored I/O](docs/IO_THROUGHPUT.md),
and [frame latency](packages/frame-metrics/README.md). Use the
[dependency audit](docs/SAFETY_AUDIT.md) to review unsafe code, assembly,
foreign calls and real-time declarations across local packages.

Build the [sweat-ui](packages/sweat-ui/README.md) demo with `make sweat-ui`
and run its focused tests with `make test-sweat-ui`.

### Reading and limiting JSON

Use `std.json.parse_unique_bounded(raw, 65536usize)` for configuration
that must reject duplicate keys, including equivalent Unicode escapes.
`parse_bounded` enforces the same node budget and keeps the last value
for each duplicate key. Both count the root, each container and all
values, including overwritten ones. Limit the input bytes separately
when reading a file or network stream.

`doc.pointer("/items/0/name")` returns the node ID of `name` in the
first item. An empty pointer selects the root. Missing or invalid paths
return `none`, while a JSON `null` has its own node ID. Use the
[RFC 6901 string form](https://www.rfc-editor.org/rfc/rfc6901.html)
with `~1` for a slash and `~0` for a tilde inside an object key.
For example, `/a~1b` selects the key `a/b`. Array indices start at zero
and reject signs or leading zeroes. Ordinary paths require no heap
allocation.

`doc.serialize_bounded(1048576usize)` fails if the encoded result would
exceed 1 MiB. The serializer writes into a single growing buffer. It
replaces cyclic references, invalid node IDs and containers deeper than
128 levels with JSON `null`.

### Reproducing a concurrency failure

```sh
./build/sweat-stage2 test --simulate examples/sim-counter --exhaustive
./build/sweat-stage2 test --simulate examples/sim-counter --exhaustive --plant-bug --html build/lost-update.html
```

The first command exercises six orderings of two workers. The second
deliberately splits the increment, exits with status 1 and prints a replay
token. Open the HTML locally to inspect each step. The
[simulation package](packages/simulation/README.md) also supports seeded
pool tests and exact-action replay with Tear 0.3.1.

### Rechecking a project

```sh
./build/sweat-stage2 check examples/capabilities --incremental
./build/sweat-stage2 test examples/capabilities --affected --json
```

To try affected tests across packages, create a workspace with a CLI member:

```sh
./build/sweat-stage2 init lab --workspace
./build/sweat-stage2 init lab/crates/reports --template cli
./build/sweat-stage2 test lab --workspace --affected
```

Package builds use the local artifact cache by default. For a single file,
add `--incremental` or choose a directory with `--cache-dir DIR`. Repeated
builds can reuse a diagnostic-free result, including after comments or
indentation change without moving code to different lines. Moving code
refreshes the source locations in debug information and runtime backtraces.
Features and dependency lint settings are part of both cache keys.
External linking, dynamic libraries, bare-metal builds and PGO bypass this
cache. `--no-cache` takes precedence over `--incremental` in either order.

Use a trusted, private cache directory. The compiler checks for corruption
and publishes entries atomically. Anyone with write access to the cache
can replace an artifact and its checksum together. Use `--no-cache` for
builds in an untrusted checkout.

`check --incremental` reuses a diagnostic-free result when the package and
its dependency sources, resolved module names and lints, manifest, compiler
stamp and command options match. A changed package gets a full semantic
check. Workspaces can skip that step for unchanged members. Set
`SWEAT_CACHE_TRACE=1` to show cache hits.

`test --affected` runs tests whose source or reachable function bodies
changed since the last successful run. The first run selects every matching
test. An exact input match after a diagnostic-free success also skips semantic
checking. Changes to shared declarations such as
types, generic functions and constants can select the whole suite.
`--filter` has its own baseline, and `--json` reports an `unchanged` count.
Use a normal test run for coverage, external fixtures, environment changes
or other inputs outside the compiler's source graph. Both modes use
`.sweat/cache` by default and accept `--cache-dir DIR`.

The [capabilities example](examples/capabilities/src/main.swt) uses named
effects and typed failures to run the same code with real files and a
clock or with deterministic test handlers. See the
[comparison with Blood](docs/BLOOD_COMPARISON.md) for current limits and
the [Blood, Odin, Goose and WasmShake review](docs/LANGUAGE_COMPARISON.md)
for the changes tested in 1.1.7 and their limits.

---

## Benchmarks: Sweat vs. `rustc -O`

These measurements predate 1.1.7. Run `make bench-rust` to compare your
build on the same workloads. The [benchmark](tests/bench_vs_rust.py)
recorded the median of five runs on an AMD Ryzen 9 8945HX with `rustc 1.98.0`.
All four builds produced the same checksums. Sweat reported `heap_live_count() == 0`.

| Metric / Kernel | Sweat `--no-opt` | **Sweat** | `rustc -O` | `rustc -O native` | Sweat vs. `rustc -O` |
|---|---:|---:|---:|---:|---:|
| Hello compile time | — | **3.6 ms** | 35.5 ms | — | **9.9× faster** |
| Hello stripped binary | — | **840 B** | 341.7 KiB | — | **416.6× smaller** |
| Hello cold start | — | **0.18 ms** | 0.58 ms | — | **3.28× faster** |
| Hello peak RSS | — | **< 64 KiB** | 1,640 KiB | — | **>26× less RAM** |
| Suite compile time | — | **5.4 ms** | 206.2 ms | — | **38.2× faster** |
| Suite stripped binary | — | **23.2 KiB** | 418.3 KiB | — | **18.0× smaller** |
| F64 Dot Product (4M × 20) | 195.6 ms | **25.7 ms** | 50.6 ms | 51.6 ms | **1.97× faster** |
| F64 SAXPY (4M × 20) | 290.5 ms | **34.9 ms** | 51.5 ms | 50.1 ms | **1.48× faster** |
| Prime Sieve (2M × 5) | 105.6 ms | **7.0 ms** | 17.0 ms | 12.3 ms | **2.43× faster** |
| Vec3 Inline Methods (20M) | 185.4 ms | **7.4 ms** | 18.8 ms | 14.8 ms | **2.53× faster** |
| 16 MiB String Eq (×40) | 15.1 ms | **14.4 ms** | 16.0 ms | 16.2 ms | **1.12× faster** |
| Concurrency (100k msgs) | 1.2 ms | **1.0 ms** | 13.3 ms | 12.0 ms | **13.74× faster** |

> Pure-Sweat stdlib throughput (`--release`, zero C dependencies): **BLAKE3 283 MB/s**, **DEFLATE L6 82+ MB/s** (faster than C `zlib`'s 77.7 MB/s), **CRC32 1,165 MB/s**, **Zstd 501 MB/s**.

---

## Architecture & Capabilities

### Language & Safety

See the [compile-time programming guide](docs/METAPROGRAMMING.md) for field queries, static branches, layout checks and field iteration in Sweat 1.1.
- **Memory & lifetimes:** Deterministic RC (lock-free single-threaded, automatic atomic upgrade on OS threads), CoW buffers, RAII `Drop` + `with`, split-RC `Box[T]` & `Weak[T]`, checked arithmetic & bounds traps (`rc=101`), checked UTF-8/list slices.
- **Type & effect system:** Generics with `where` bounds, traits & operator overloading, custom `Iterator`, executable `requires`/`ensures`/`old(...)` contracts, user-defined algebraic `effect`s (incl. `multishot` continuations), `comptime`/reflection/hygienic macros.
- **Derives & guardrails:** `@derive(Eq, Hash, Json, Debug, Zeroize, ZeroizeOnDrop, Binary)`, `@forbid(unsafe)` (`E1801`), `@deny(unused_must_use)` (`E1802`), `@cfg(...)`, multi-crate `--workspace` builds.

### Native Optimizer & Multi-Target Backends
- **Optimizer:** Linear-scan regalloc (`x86-64` & `AArch64`), zero-spill hot-loop & immediate ALU/rotate/pow2-div codegen, 32-bit BCE, RIP-relative `match` jump tables, SROA, LICM, `Box` stack promotion, self-TCO, whole-program DCE, **AVX-512F / AVX2+FMA / NEON** SIMD, and two-tier BLAKE3-256 `--incremental` builds.
- **Native targets** include `x86_64-linux` (840 B PIE), `aarch64-linux` (792 B PIE), `wasm32` (Wasm 1.0 MVP / WASI), `uefi-x64` (`BOOTX64.EFI` PE32+), `macos-aarch64` (Mach-O), `windows-x64` (PE32+), plus [iOS device and simulator objects](docs/IOS.md) and `--kernel`/`--freestanding` Ring-0/EL1 mode (`@repr(C, packed)`, `@align`, `@naked`, `@interrupt`, `volatile_*`, zero-external-assembler `asm!`), opt-in `--link-c`, `std.ffi.DynLib`, `sweat bindgen`, and zero-libc hot code reload (`sweat build --dylib` + `std.hotreload`, [example](examples/hot-reload/)). The macOS, Windows and UEFI backends support a subset of the language. [Target restrictions and build checks](compiler/README.md#choosing-a-target)

### Standard Library

The [1.3.2 library reference](docs/agent/llms-full.txt) covers 80 modules and
8,399 symbols, including compiler intrinsics in `std.rt`, explicit allocators
and composable effect-based dependency injection in [`std.alloc` and `std.caps`](docs/ALLOCATORS_AND_DI.md). Use `std.mem.replace`
to take ownership of a field or list element while keeping the slot initialized
(alongside `std.mem.swap`, alignment helpers, and fast CoW-safe byte slice helpers).
Use [collections and text processing](docs/COLLECTIONS.md) for double-ended
queues, priority queues, sorted lookups, set operations, reusable text buffers
and lazy line parsing. The guide includes the search benchmark and optional
Go and Rust comparisons.

| Domain | Modules |
|---|---|
| **Core & Runtime** | `std.core`, `std.mem`, `std.collections` (`BitSet`, `LruCache`, `BloomFilter`, `sort_stable`, `sort_strings`, radix sorts), `std.bigint` (`BigInt` with Karatsuba & Knuth D), `std.strings`, `std.io`, `std.fs` (`fsync` `atomic_write`/`atomic_write_bytes`), `std.path` (NFA `glob_match`), `std.env`, `std.time` (absolute-deadline sleep, `FramePacer`, `FixedTimestep`), `std.math`, `std.simd` (`F32x4`/`F32x8`/`F64x2`/`I32x4`/`U32x4`/`I64x2`/`U8x16` + bulk kernels), `std.cli`, `std.log` |
| **Concurrency & Systems** | `std.thread` (M:N work-stealing `TaskPool`, futex `SyncMutex`/`SyncChannel`, SCHED_FIFO/RR/DEADLINE, CPU affinity, `mlockall`), `std.alloc` (explicit `Allocator` trait, `System`/`Bump`/`FixedBuffer`/`StackBuffer`/`Tracking`/`Failing` allocators, `AllocList`/`AllocBytes`/`AllocBox`, injectable `Alloc` effect), `std.arena`, `std.ring`, `std.caps` (composable row-polymorphic DI handlers), `std.ffi`, `std.hotreload`, `std.sandbox` (Linux Landlock/seccomp, macOS Seatbelt SBPL, Windows Job Objects + Restricted Token) |
| **Cross-OS Desktop, PTY & IPC** | `std.gui` (unified `GuiWindow` + `NativeSurfaceHandle`), `std.pty` (unified `CrossPty`), `std.input` (evdev gamepads: normalised state, hot-plug, rumble), `std.wayland` (Linux SHM/clipboard/HiDPI/evdev + `sweat wl-scan`), `std.cocoa` (macOS AppKit/CoreGraphics/Darwin PTY/Seatbelt), `std.win32` (Windows HWND/StretchDIBits/HiDPI/ConPTY/Job Objects), `std.dbus`, `std.unix`, `std.proc`, `std.os` |
| **Post-Quantum & Modern Crypto** | `std.pqc` (`ML-KEM-1024`, `ML-DSA-65`/`87`, `X25519`, `Ed25519`, `AES-128/256-GCM` with AES-NI + PCLMULQDQ, `BLAKE3`, `BLAKE2b`, `ChaCha20-Poly1305`, `Argon2id`, `SHA-2`/`SHA-3`, `ct_eq`, 64-bit `secure_zero`), `std.zeroize` |
| **Networking & Protocols** | `std.net` (IPv4/IPv6), `std.dns`, `std.url`, `std.tls` (TLS 1.3 client & server), `std.http`, `std.ws`, `std.quic` (QUIC v1 packet codecs, certificate-verified sockets, multiplexed streams, automatic 1-RTT key rotation and experimental [HTTP/3 with static or dynamic QPACK](docs/HTTP3.md)), `std.mail` (MIME/SMTP+STARTTLS/IMAP) |
| **Data, Storage & Text** | `std.sqlite` (embedded SQLite Format v3), `std.compress` (DEFLATE/zlib/gzip/Zstd/LZ4 block & frame/XXH32/CRC32/CRC32C), `std.xz` (XZ decoding), `std.archive` (TAR/ZIP), `std.bin` (Postcard 1.x), `std.json` (`JsonCursor` + `@derive(Json)`), `std.csv` (RFC 4180), `std.toml`, `std.xml`, `std.regex`, `std.unicode` (16.0.0), `std.datetime` (TZif), `std.base64`, `std.uuid` |
| **Media, Graphics & GPU UI** | `std.image` (PNG/JPEG, GIF encoding, 2D primitives), `std.kms` (Linux DRM/KMS), `std.font` (TrueType/OpenType + `GlyphCache`), `std.pdf` (PDF 1.7), `std.vecmath` (F32 Vec/Quat/Mat4, projections, frustum culling, sRGB), `std.dsp` (biquads, FFT, windows, resampler, dither), `std.audio` (ALSA PCM playback/capture, real-time `AudioStream` with opt-in `SCHED_FIFO`/`mlockall`, WAV codec), `std.flac` (RFC 9639 FLAC decoder/encoder), `std.vulkan` (Vulkan 1.3 compute/graphics + Wayland swapchain through the system loader; FFI, needs `--link-c`), plus [`packages/sweat-ui`](packages/sweat-ui/) (GPUI/Rune-style GPU UI library) |

Use `std.env.arg_at(i)` on native targets to copy a single command-line argument. Index zero is the program name. A missing argument returns `none` and an empty argument returns `some("")`. Use `std.env.args()` when you need the whole list.

`std.json` retains the input and exposes byte spans. Use `JsonDoc.as_int` for representable integers, `as_f64` for binary64 conversion and `as_number_text` when exact decimal spelling matters. The parser accepts one complete document and decodes UTF-16 escape pairs into UTF-8.

`std.sqlite` supports rollback journals and WAL. A WAL commit can update only
the `-wal` file. For cache invalidation, read `PRAGMA sweat_change_counter`
in the same transaction as the data and compare revisions for equality.
Use `PRAGMA secure_delete=ON` to zero deleted content in database pages.
[SQLite journaling and deletion](docs/SQLITE.md)
describes checkpoints, retained copies and `FAST` mode.

`std.pqc.cpace255_map` accepts a 64-byte SHA-512 digest of the CPace255
generator string. It returns a 32-byte Montgomery coordinate for X25519,
or empty bytes for an invalid length. Use `x25519_shared_secret_checked`
for the peer exchange and authenticate the protocol transcript.

`TlsConfig.spki_pins` defaults to an empty list, preserving normal CA and
hostname verification. For a relay with a trusted key, supply one or two
32-byte SHA-256 digests of the leaf certificate's DER SubjectPublicKeyInfo.
Either key can authenticate the server during rotation, including with a
self-signed certificate. This replaces CA and hostname matching. Certificate
dates, key usage, CertificateVerify and Finished still apply. A mismatch
fails the handshake even if a configured CA would trust the certificate.
Obtain the pins through an authenticated channel. Pinning requires a full
handshake and cannot be combined with disabled verification.

`WsConn.upgrade_stream(tcp, tls, url, name, value)` upgrades a connected
stream. For `ws`, pass `Option.some(socket)` and `TlsStream.dummy_closed()`;
for `wss`, pass `Option.none` and the connected TLS stream. The upgrade takes
ownership, including on handshake failure. Pass two empty strings to omit
the extra header. `buffered()` reports unread bytes, possibly a partial frame.

On Windows, `Command.owned_job()` starts the child suspended and resumes it
after assigning it to a kill-on-close Job Object. Setup failure fails the
spawn. `kill_pid` with a nonzero signal terminates the owned tree; reaping
the child or exiting the parent releases the job. Omit `owned_job()` for
independent launches. `std.win32.win32_console_mode(Option.none)` enters VT
mode; restore with `Option.some(saved)`. `win32_console_read(timeout_ms)`
returns UTF-16 units, an empty list on timeout, `[0]` for non-text activity,
or `none` on failure.

TLS and QUIC support Ed25519 client certificates on verified connections.
For P-256 client certificates on Linux x86-64, install OpenSSL 3 development
files and build with `--features openssl-p256 --link-c -lcrypto`. This links
libc and libcrypto. Import an unencrypted PKCS#8 key with
`ClientIdentity.from_openssl_p256_pkcs8_der` or `from_openssl_p256_pem`.
Use a trusted OpenSSL configuration. Prefer DER in a buffer you can wipe
after import. The default zero-libc build rejects these constructors.

The `std.pqc` HKDF expand functions return empty bytes if the requested output exceeds 255 hash blocks.

`std.image.Image.copy_rect(src, sx, sy, w, h, dx, dy)` copies RGBA bytes without alpha blending, clipping source and destination together. For scrolling within one image, use `(inout image).copy_rect_within(sx, sy, w, h, dx, dy)`; overlaps behave as if read from a snapshot, but uniquely owned images need no temporary allocation. For example, `(inout viewport).copy_rect_within(0i32, 24i32, 2560i32, 1576i32, 0i32, 0i32)` scrolls existing pixels upward by 24 rows; repaint the exposed bottom rows afterward. Both methods ignore nonpositive or fully clipped extents, preserve shared-image value semantics, and panic on undersized pixel storage when a copy intersects the image.

`std.wayland.WlShmBuffer.blit_rgba` converts RGBA to ARGB8888 through the native `std.rt.swap_rb(dst, src, n_pixels)` runtime helper. This helper uses AVX2 or SSE2 on x86-64 and REV plus ROR on AArch64, so a 2560×1600 upload costs about as much as a `memcpy`. `blit_rgba_rect(rgba, src_w, src_h, x, y, w, h)` uploads only a damaged region to the same position. Pair it with `wl_surface.damage_buffer`.

`std.rt.str_from_parts(ptr, len)` takes ownership of a `heap_alloc` buffer; dropping the String frees it, so never `heap_free(str_ptr(s))` on such a String. The x86-64 and AArch64 runtimes reject double frees, frees of string literals, and use after free with `panic: runtime panic` (exit 101).

---

## Repository Map

| Directory / File | Contents |
|---|---|
| [`compiler/`](compiler/) | Self-hosted Sweat compiler, optimizer, native backends, embedded standard library, LSP, MCP, REPL and package manager |
| [`apps/`](apps/) | 57 [Linux command-line tools](apps/README.md) built by `make cli-tools`, plus `spack`, `sgpu` and `smotion`. See the [command index](apps/ROADMAP.md) and [local benchmark results](apps/BENCHMARKS.md). |
| [`packages/`](packages/) | First-party libraries including [Sweat UI](packages/sweat-ui/), [Charts](packages/charts/), [DataFrames](packages/dataframe/), [Redis](packages/redis/), [PostgreSQL](packages/postgres/) and the [render graph](packages/render-graph/) |
| [`bootstrap/`](bootstrap/) | Pinned Linux x86-64 Sweat compiler, checksums and reproduction instructions |
| [`examples/`](examples/) | Start with [`hello`](examples/hello/), an [HTTP server](examples/tase-httpd/), a [browser](examples/tase-browser/) or a [concurrency simulation](examples/sim-counter/) |
| [`docs/`](docs/) | Documentation hub: [grammar.lark](docs/grammar.lark), [diagnostics.md](docs/diagnostics.md), [AUDIT.md](docs/AUDIT.md), [BROWSER_BENCHMARK.md](docs/BROWSER_BENCHMARK.md), [LINGUIST.md](docs/LINGUIST.md), and [`docs/agent/`](docs/agent/) |
| [`editors/`](editors/) | VS Code extension (`editors/vscode/`), TextMate grammar (also at [`taserob/grammar`](https://github.com/taserob/grammar)), GDB pretty-printers (`editors/gdb/`), LLDB providers (`editors/lldb/`), and Tree-sitter grammar (`editors/tree-sitter-sweat/`) |
| [`tests/`](tests/) | Functional, concurrency, security, cross-target and fuzz tests, plus workload and browser benchmarks |
| [`tools/`](tools/) | [Native developer tools](tools/README.md), including the [dictionary generator](tools/agent-dict/), [MCP server](tools/sweat-mcp/) and [source audit](tools/sweat_audit/) |
| [`SPEC.md`](SPEC.md) · [`AGENTS.md`](AGENTS.md) | Normative language specification with tested examples and AI agent quick-start guide |

---

## AI Agents & MCP

The [agent dictionary](docs/agent/dictionary.json) includes compiler-extracted standard library signatures, diagnostics, common pitfalls and verified recipes. The [primer](docs/agent/llms.txt) lists the current counts.

- **Files:** [AGENTS.md](AGENTS.md) · [docs/agent/llms.txt](docs/agent/llms.txt) · [docs/agent/llms-full.txt](docs/agent/llms-full.txt) · [docs/agent/dictionary.json](docs/agent/dictionary.json) · [docs/agent/mcp.json](docs/agent/mcp.json)
- **Hosted online:** `https://sweat.sh/docs/` · `https://sweat.sh/llms.txt` · `https://sweat.sh/llms-full.txt` · `https://sweat.sh/agent/dictionary.json` · `https://sweat.sh/.well-known/mcp.json`
- [Standalone MCP server](tools/sweat-mcp/README.md) with five resources and 69 tools. Start with `sweat_onboarding {}` or `build/sweat-mcp --call sweat_onboarding` to check installation and policy. Use `sweat_gate` for a combined report and `sweat_verify` to check several build targets in one call. Check `stages.test.executed` in the report: by default the server only lists tests.
- Pass `verify_contracts=true` to `sweat_check` or `sweat_gate` to see which clauses the compiler proved, refuted or kept as runtime checks.
- Run `sweat query impact compiler str_eq` to list affected callers and tests. A qualified name such as `sweatc.mem.str_eq` selects a single module. The same filter works with `callers`, `callees`, `effect_set` and `failure_points`.
- The built-in `sweat mcp` server is deprecated. Use `sweat-mcp` for MCP clients or `sweat query` for command-line queries.
- **Verify freshness:** `make check-dev-tools && python3 tests/test_agent_mcp.py`

---

## License & Trademarks

Licensed under the **MIT License** (SPDX `MIT`). See [LICENSE](LICENSE). Copyright (c) 2026 Tase Technologies.

**"Sweat"**, **"Sweat Language"**, **`sweat.sh`**, and the Sweat/Tase logos are trademarks of **Tase Technologies** — the MIT License covers the code only. See [TRADEMARK.md](TRADEMARK.md) for permitted and restricted uses.
