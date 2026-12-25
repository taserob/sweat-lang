# Offline Sweat packages

The Linux preview includes source for the following libraries. Each directory
has its own manifest. Keep the directory layout intact so that packages such
as `chart_input` can resolve their sibling dependencies.

| Import | Directory | Use |
|---|---|---|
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
| `lineio` | [lineio](lineio/) | Read LF or NUL records while preserving partial final lines |
| `numeric` | [numeric](numeric/) | Compute exact integers and decimal amounts |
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
| `sweat_eval` | [sweat-eval](sweat-eval/) | Deterministic evaluation framework with 35 checks, Sweat quality gates, `sgit` worktree isolation, comparison and 6 report formats |
| `sweat_gpu` | [sweat-gpu](sweat-gpu/) | Native GPU/shader layer with SPIR-V reflection, typed uniform codegen, shader bundling, motion tracks, deterministic mock and Vulkan 1.3 headless rendering |
| `sweat_motion` | [sweat-motion](sweat-motion/) | Compose and edit Vulkan motion graphics with video, 3D models, effects and audio |
| `sweat_ui` | [sweat-ui](sweat-ui/) | Build native interfaces |
| `sweat_vcs` | [sweat-vcs](sweat-vcs/) | Native BLAKE3/Zstd VCS with AST merge, PQC signing, GitHub sync, 100k-agent hub and Cortex feed |
| `uring` | [uring](uring/) | Submit batches of Linux file operations |
| `vector_search` | [vector-search](vector-search/) | Find exact or approximate cosine matches with flat and HNSW indexes |
| `walk` | [walk](walk/) | Traverse Linux directory entries and metadata |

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
