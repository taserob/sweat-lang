# Offline Sweat packages

The Linux preview includes source for the following libraries. Each directory
has its own manifest. Keep the directory layout intact so that packages such
as `chart_input` can resolve their sibling dependencies.

| Import | Directory | Use |
|---|---|---|
| `audio_dsp` | [audio-dsp](audio-dsp/) | `@realtime`-verified zero-alloc audio DSP engine (biquads, FFT, mixer, spatializer, resampler, synth, WAV/ALSA output) |
| `chart_input` | [chart-input](chart-input/) | Read delimited, JSON, columnar and PostgreSQL data into reports |
| `charts` | [charts](charts/) | Build interactive charts, tables and dashboards |
| `codeccli` | [codeccli](codeccli/) | Parse codec options and enforce input and output limits |
| `concurrency_check` | [concurrency-check](concurrency-check/) | Explore thread interleavings and trace events |
| `dataframe` | [dataframe](dataframe/) | Transform tables, join datasets and read columnar formats |
| `dispatch` | [dispatch](dispatch/) | Choose CPU implementations for checksums and Hamming distance |
| `download` | [download](download/) | Stream IPv4 HTTP downloads with bounded redirects and resume |
| `ecs` | [ecs](ecs/) | Build sparse-set entity component systems with pack queries and zero steady-state allocations |
| `fibers` | [fibers](fibers/) | Suspend Linux tasks on socket readiness, timers, messages and worker results |
| `frame_metrics` | [frame-metrics](frame-metrics/) | Record frame times without allocating during recording |
| `hashcli` | [hashcli](hashcli/) | Stream SHA-256 and BLAKE3 checksums and verify manifests |
| `jobs` | [jobs](jobs/) | Prepare direct child commands and handle exit status and intervals |
| `kv` | [kv](kv/) | Crash-safe embedded BLAKE3-checksummed WAL + LSM-tree KV and time-series store |
| `lineio` | [lineio](lineio/) | Read LF or NUL records while preserving partial final lines |
| `mcp` | [mcp](mcp/) | Zero-libc `@forbid(unsafe)` Model Context Protocol (MCP) JSON-RPC 2.0 client and server SDK with stdio, Streamable HTTP/SSE, and OAuth 2.1 Bearer/PKCE S256 |
| `net_async` | [net-async](net-async/) | Zero-libc async TLS 1.3, HTTP/2, pooled HTTP client, UDP DNS, and binary RPC suite |
| `numeric` | [numeric](numeric/) | Compute exact integers and decimal amounts |
| `physics` | [physics](physics/) | Deterministic `std.simd`-accelerated 2D and 3D rigid-body physics engine with ECS bridge |
| `pipeline` | [pipeline](pipeline/) | Use bounded multi-producer queues with deadlines |
| `pool` | [pool](pool/) | Reuse fixed-capacity storage with checked handles |
| `postgres` | [postgres](postgres/) | Connect to PostgreSQL and manage pooled connections |
| `procview` | [procview](procview/) | Sample Linux process CPU and memory through procfs |
| `property` | [property](property/) | Generate typed test inputs, shrink a failure and replay its choices |
| `records` | [records](records/) | Read buffered records from files and streams |
| `redis` | [redis](redis/) | Use RESP2, pipelines and connection pools |
| `render_graph` | [render-graph](render-graph/) | Plan render pass dependencies and barriers |
| `service` | [service](service/) | Add background jobs, retries, health checks and telemetry |
| `shader_reload` | [shader-reload](shader-reload/) | Watch and verify signed shader changes |
| `simulation` | [simulation](simulation/) | Generate, minimize and replay deterministic model tests |
| `sql` | [sql](sql/) | Zero-libc `@forbid(unsafe)` unified typed SQL facade with `Db` effect, injection-safe `SqlQuery`, SQLite, PostgreSQL extended-query adapter, and `MockDb` |
| `sweat_eval` | [sweat-eval](sweat-eval/) | Deterministic evaluation framework with 35 checks, Sweat quality gates, `sgit` worktree isolation, comparison and 6 report formats |
| `sweat_gpu` | [sweat-gpu](sweat-gpu/) | Native GPU/shader layer with SPIR-V reflection, typed uniform codegen, shader bundling, motion tracks, deterministic mock and Vulkan 1.3 headless rendering |
| `sweat_motion` | [sweat-motion](sweat-motion/) | Compose and edit Vulkan motion graphics with video, 3D models, effects and audio |
| `sweat_train` | [sweat-train](sweat-train/) | Zero-libc `@forbid(unsafe)` LLM pretraining, LoRA/DoRA/QLoRA fine-tuning, DPO/ORPO/GRPO alignment, FlashAttention-2, autograd, and SPIR-V/Vulkan 1.3 training kernels |
| `sweat_ui` | [sweat-ui](sweat-ui/) | Build native interfaces |
| `sweat_vcs` | [sweat-vcs](sweat-vcs/) | Native BLAKE3/Zstd VCS with AST merge, PQC signing, GitHub sync, 100k-agent hub and Cortex feed |
| `sweat_web` | [sweat-web](sweat-web/) | Full-stack web framework with SSR, VDOM-free islands, HMR, SSG, and WinterCG edge workers |
| `tensor` | [tensor](tensor/) | Zero-libc local AI tensors, quantized Q8_0/Q4_0 kernels, Safetensors & GGUF v2/v3 reader, and Transformer inference |
| `uring` | [uring](uring/) | Submit batches of Linux file operations |
| `vector_search` | [vector-search](vector-search/) | Find exact or approximate cosine matches with flat and HNSW indexes |
| `walk` | [walk](walk/) | Traverse Linux directory entries and metadata |
| `window` | [window](window/) | Cross-platform application window, input state, fixed-timestep loop, RGBA surface handoff, and headless CI driver |

## Try a package

From an extracted preview, run the commands below. The example uses a
relative dependency so you can move the project and its packages together.

```sh
./bin/sweat init totals
cd totals
```

Replace `src/main.swt` with this program.

```sweat
module totals.main

use numeric (Decimal)
use std.io (println)

fn main() io {
  let price = Decimal.parse("19.95") else panic("invalid price")
  let count = Decimal.parse("3") else panic("invalid count")
  let total = price.mul(count) else panic("amount too large")
  println(total.to_string())
}
```

```sh
../bin/sweat add numeric --path ../packages/numeric
../bin/sweat lock --check
../bin/sweat build --release --strip -o receipt
./receipt
```

The result is `59.85`. Review the manifest and lockfile when updating.
Keep local dependencies in a trusted location. Review any changed dependency
before regenerating a lock. For shared releases, see the signed local registry
guide in the Sweat repository. Some packages require platform features,
graphics drivers or a database server. Their inclusion does not install
those services or enable kernel features.
