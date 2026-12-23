# Sweat alpha readiness

This assessment covers the developer preview. Most workload data comes from Linux. The [release checklist](RELEASE.md) gives the commands
for repeating them and recording the exact compiler and archive digests.

| Area | Assessment | Evidence and limits |
|---|---|---|
| Concurrency | Ready for Linux alpha testing | The loopback load test processed 102,403 requests from 32 clients and drained with idle and partially written connections still open. It checks response contents, job counts, payload reservations, live allocations and file descriptors. Local PostgreSQL and Valkey tests cover connection pools, retries and worker recovery. Long-running production workloads still need field data. |
| Memory safety | Independent review pending | Valgrind Memcheck, Sweat's sanitizer, heap counters and descriptor checks cover different failures. A separate reviewer has yet to validate the allocator, generated ownership logic and concurrent cleanup. |
| Security | External review pending | Local checks cover TLS and HTTP behavior, input limits, package verification and release signature failures. Follow [SECURITY.md](../SECURITY.md) for private reporting. |
| Cross-platform compatibility | Partial | Linux x86-64 runs natively. Linux ARM64 rebuilds the compiler and runs the preview under QEMU. The [desktop smoke tests](../tests/desktop_smoke.py) check local development on macOS ARM64 and Windows x64. [Desktop limits](DESKTOP.md) apply. UEFI and Wasm have separate backend tests. |
| Installation | Ready on tested Linux targets | A clean prefix, paths with spaces, repeated installation, removal and preservation of unrelated files and symlinks are covered by the [preview tests](../tests/test_preview.py). |
| Release infrastructure | Local process ready | Both compilers rebuild themselves and the archives carry source checksums. The [signature rehearsal](../tests/test_release.py) uses disposable keys. A distributed build needs a maintainer signature and a separately trusted public key. |
| Package ecosystem | Early | The 1.1.7 SDKs include [29 first-party packages](../packages/README.md), dependency locking and signed local registry support. Independent maintainers, third-party compatibility and adoption require evidence outside this repository. |

## Release workloads on 2026-12-14

These local runs used the compiler and packages rebuilt from `7a3c7b7`
with the extended test harnesses in this checkout. The Linux x86-64 compiler
SHA-256 was `f3b86f0af22728dcb4eb24d39d9e094805df33ef97b796138135ba9cce1480d5`.

* **HTTP** verified 2,097,152 echoed responses in 85.17 seconds, including
  client setup and validation. Each of 128 waves connected 512 clients to
  each of four separate loopback listeners before sending eight pipelined
  requests per client. All four processes reported the expected totals and
  drained. This measures aggregate capacity across four processes.
* **Databases** ran concurrently over local Unix sockets. PostgreSQL verified
  5,000,000 parameterized SELECTs in 151.769 seconds. Redis verified 7,372,800
  commands per case across sequential PING, pipelined PING and pipelined
  EXISTS, totaling 22,118,400 commands in 143.817 seconds. Timings exclude
  warmup. Sustained writes, persistence and remote latency remain unmeasured.
* **Graphics** rendered a 1920×1080 offscreen triangle on a Radeon 610M
  with a readback copy and fence wait per frame. The first run printed
  during measurement and missed 0, 17 and 30 deadlines respectively.
  With reporting deferred until each ten-second sample finished, two
  consecutive runs met every deadline. The table measures time from
  scheduled start through completion, including late wakeups. Display
  presentation and complex scenes remain untested.
* **Hosts** passed hello and checked arithmetic in both compiler modes on
  native Linux x86-64 and Windows 10 x64. Linux ARM64 passed under QEMU.
  The Windows kit exercises generated binaries only.
* **Local safety checks** passed `make check-security` including the
  Memcheck and Helgrind controls. Independent review remains outstanding.

| Target FPS | Frames across both buffered runs | Missed deadlines | Run 1 p99 | Run 2 p99 |
|---|---:|---:|---:|---:|
| 60 | 1,200 | 0 | 1.672 ms | 1.686 ms |
| 120 | 2,400 | 0 | 1.655 ms | 1.632 ms |
| 240 | 4,800 | 0 | 2.211 ms | 2.210 ms |

Run the HTTP test with enough file descriptors for 2,048 clients. Supply
the PostgreSQL binary directory and Redis server path for live tests.
Check the printed deadline counts separately from the Vulkan functional
test result. Raw timings in nanoseconds go to `build/test_vulkan/pacing.log`.

```sh
python3 tests/test_http_scale.py --compiler build/sweat
python3 tests/test_postgres.py --compiler build/sweat --bindir "$PG_BINDIR" --bench --bench-rounds 5000
python3 tests/test_redis.py --compiler build/sweat --server "$REDIS_SERVER" --bench --bench-rounds 1800
SWEAT_FRAME_PACING=1 python3 tests/test_vulkan.py --compiler build/sweat
make check-security
```

## What the tests measure

[Concurrent HTTP](../tests/test_http_load.py) uses real TCP connections to
a local Sweat server backed by a bounded job supervisor. It mixes small and
large requests, incomplete uploads, connection reuse and chunked bodies.
The timing covers shutdown after a stop request. It does not measure
internet latency, sustained throughput or recovery from a host failure.
See [shutdown semantics](NESTED_POOL.md#concurrent-http-shutdown).

[Local security checks](SECURITY_TESTING.md) cover the compiler and
production allocator under Memcheck, then use a separate diagnostic
allocator to track individual objects. The controls caught an overrun,
a write after free, a leak and a data race. Both reactor and pool
workloads passed the hardened, Memcheck and Helgrind runs. The HTTP
test passed both Memcheck modes on smaller 99-request workloads.

A three-minute local run completed 65,197,440 allocation operations under
a 256 MiB address-space limit and 826 worker and reactor cycles. The
separate memory pressure control verified a panic when a 64 MiB request
exceeded a 32 MiB process limit. Record a multi-hour run separately.
These results apply to the observed Linux x86-64 executions.

## Independent review handoff

1. Identify the candidate by source revision, build options, seed hash,
   compiler digest and signed archive manifest. Rebuild in an isolated
   checkout. Record which host and tool versions ran each check.
2. For memory safety, follow shared ownership from the compiler's drop
   insertion through both native backends. Check thread join ownership,
   channel cancellation, reactor registration changes, partial initialization,
   and the lifetime of mapped storage. Include error paths and teardown.
3. For security, review the boundaries for compiler inputs, package trust,
   build caches, protocol parsing, filesystem operations and distribution
   keys. Document coverage and record the scope omitted from the review.
4. For each issue, record its impact, affected versions, a minimal
   reproduction using synthetic data, the fix and an independent retest.
   Send sensitive evidence through the private channel. Publish only a
   disclosure-safe summary approved by the maintainer and reviewer.

The sole maintainer is [@taserob](https://github.com/taserob). A review
can be independent without transferring project or release authority.
