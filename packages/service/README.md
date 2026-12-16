# Service runtime

Run the [inventory example](example/src/main.swt) from the repository root. It injects two transient failures, retries the lookup, writes a structured log to stderr and prints an OpenTelemetry trace batch to stdout. The example runs offline.

```sh
build/sweat-stage2 build packages/service/example --release --strip -o build/inventory
build/inventory > build/traces.json
python3 tests/test_service.py --compiler build/sweat-stage2
```

Add `--aarch64` to the test command to run the release suite under QEMU as well. The native suite runs both leak-check and release builds. It covers shared state across eight workers, competing probes, stale completions, retry deadlines, oversized batches and independent Python decoding of the output.

Add a path dependency in your application's `sweat.json`. Adjust the path relative to that file.

```json
{
  "dependencies": { "service": { "path": "../../packages/service" } }
}
```

## Retry and isolate a dependency

```sweat
use service (CircuitBreaker, Failure, RetryPolicy, guarded, retry)
use std.time (monotonic_ns)

fn load(breaker: CircuitBreaker, policy: RetryPolicy, fetch: fn() drops(io) io -> Result[String, Failure]) io fails Failure -> String {
  let deadline = monotonic_ns() + 2000000000u64
  retry(policy, deadline, fn(attempt: USize) -> Result[String, Failure] {
    guarded(breaker, fetch)
  })?
}
```

Create a breaker per downstream service and share it across calls. The example wraps each attempt in `guarded`, so each attempt affects the breaker. Wrapping an entire retry sequence counts only the final outcome.

- `RetryPolicy.new(attempts, initial_ns, cap_ns)` counts the first call as attempt one. The initial delay must be positive and fit under the cap. Each subsequent delay doubles up to the cap. Timing jitter spreads each sleep between half and all of its calculated delay. Inspect that maximum with `policy.delay_ns(retry_number)`.
- `retry` only retries `Failure.transient(code)`. It refuses a sleep or another attempt that would start at or after the absolute monotonic deadline. An in-flight callback must enforce its own I/O timeout. A completed success is final. Sleeping blocks the calling thread. Only retry idempotent operations or use an idempotency key.
- `CircuitBreaker.new(threshold, cooldown_ns)` requires two positive numbers. Transient failures, timeouts and unavailable dependencies count towards the consecutive failure threshold. A success or a permanent response such as a client error establishes reachability and resets that count. An open breaker rejects calls with `Failure.circuit_open` until cooldown expires. The next caller runs a single probe while concurrent attempts fail fast. A failed probe starts a fresh cooldown. Late completions from before a trip cannot change the new state. The mutex is released before running user code. Configure finite timeouts so a probe cannot hang indefinitely.
- For tests, `FaultPlan.new(every, limit, failure)` injects a failure at every Nth `plan.check()` for the first `limit` such calls. Copies share an atomic call counter. Check at a file, allocation or network boundary to simulate a returned error without touching the underlying resource. The plan does not modify system calls or kernel state.

## Admission and shutdown

Use `service.lifecycle` to share a `Lifecycle.new(limit)` across request handlers. The limit must be between 1 and 1,073,741,823. On Linux, `admitted(life, handler)` reserves a slot with an atomic compare-and-exchange. It returns `Rejected.busy` at capacity or `Rejected.stopping` during shutdown, without invoking the handler. Returning a `Result` from the handler keeps handler and admission errors separate. Slots are released on both success and returned errors.

On shutdown, call `life.stop()` and stop accepting connections. From outside the handlers, call `life.drain_until(monotonic_ns() + grace_ns)` before releasing shared resources. Multiple callers can wait on the same futex. A timeout returns false and leaves admission closed. Inspect `life.in_flight()` and continue draining or initiate application-level cancellation. Handlers must await the work they own. The lifecycle tracks the callback duration only.

## Logs and traces

Use `service.telemetry` to create `Fields`, build a `Span` and serialize a log or trace. The example demonstrates how to correlate a request and a child lookup.

- `Fields.add` accepts up to 32 unique keys of 1–128 ASCII letters, digits, underscores, dots or hyphens. It returns false on invalid input or duplicates. Text values are limited to 1024 bytes. Other values are signed integers, booleans and explicit `Value.redacted`.
- `log_json` emits one escaped JSON record with a Unix millisecond timestamp, severity, message, fields and optional trace and span IDs. Messages are limited to 4096 bytes. Write the result to the application's chosen log sink. Add a newline for JSON Lines.
- Use a fixed allowlist of safe fields. Common credential names containing authorization, cookie, password, token, secret or API key variants trigger redaction. This heuristic cannot recognize arbitrary secrets. Keep credentials and personal information out of messages, names and raw field values.
- `TraceContext.parse` accepts a [W3C traceparent](https://www.w3.org/TR/trace-context/) version 00 header. It rejects malformed and all-zero IDs. Pass its option directly to `Span.start` for trusted upstreams. At an untrusted boundary start a fresh trace with `Option.none` to prevent spoofing or remote sampling control. Propagate `span.context().traceparent()` to downstreams. Only the sampled flag is propagated. The package does not forward baggage or tracestate.
- `Span.start` creates IDs using the OS random source. Local children share a monotonic clock anchor. Root wall time has millisecond precision. Call `span.finish(failed, fields)` once per span. Span and service names must be 1–256 bytes.
- `traces_json` encodes a batch of up to 256 finished spans as an [OTLP/HTTP JSON](https://opentelemetry.io/docs/specs/otlp/) request. It skips unsampled spans and rejects batches exceeding 1 MiB of encoded span rows before adding the envelope. The caller owns buffering, backpressure, transport, collector response handling and shutdown. Send the body with `Content-Type: application/json` to a trusted collector's `/v1/traces` endpoint. For a local development collector, try the following command.

```sh
curl --fail-with-body --max-time 5 -H 'Content-Type: application/json' \
  --data-binary @build/traces.json http://127.0.0.1:4318/v1/traces
```

## Request metrics

`service.metrics` provides worker-local `RequestMetrics` and shared `SharedMetrics`. Record one duration per completed request in nanoseconds, including errors. Worker-local recording uses fixed storage and supports `@realtime`. Merge non-overlapping counters or use the synchronized handle on ordinary worker threads. A counter overflow returns false without changing the snapshot.

```sweat
let metrics = SharedMetrics.new()
let recorded = metrics.record(320000u64, false)
let text = metrics.snapshot().prometheus()
```

Serve the resulting text using `Content-Type: text/plain; version=0.0.4` on a protected metrics endpoint. The [Prometheus exposition](https://prometheus.io/docs/instrumenting/exposition_formats/) contains `sweat_request_failures_total` and a cumulative `sweat_request_duration_seconds` histogram with sum and count. Inclusive bucket limits double from 64 microseconds to 8.388608 seconds, followed by +Inf. Formatting happens after releasing the snapshot lock.

## Health probes

Create `Health.new(life, timeout_ns)` from the same `Lifecycle` used for admission. A positive heartbeat timeout starts the service live and unready. Report dependency availability periodically with `health.report(available)` from the application loop. Read `health.snapshot()` from a separate probe handler. This keeps checks off the dependency path and lets the probe report overload even when normal admission is closed.

- Return `snapshot.live_status()` on the liveness endpoint. Missing a heartbeat for the full timeout produces 503. A successful heartbeat restores liveness even when a dependency is unavailable.
- Return `snapshot.ready_status()` on the readiness endpoint. A worker is ready when its latest heartbeat is fresh and healthy, admission remains open and at least one slot is free.
- Use `snapshot.json()` for an escaped response with live, ready, stopping and in-flight fields. The snapshot contains no backend credentials or exception messages. Protect probe endpoints as operational metadata.

## Local background jobs

Use `service.jobs` for bounded, in-process jobs. A supervisor owns its worker threads. Copy a sender to each producer.

```sweat
use service.jobs (Supervisor, Cancellation, Outcome)
use std.time (monotonic_ns)

fn run_job() io {
  var pool = Supervisor.new(2usize, 64usize, 4096usize, fn(payload: String, token: Cancellation) -> Outcome {
    if token.requested() { return Outcome.cancelled }
    if payload.is_empty() { return Outcome.failed(400) }
    Outcome.done
  }) else panic("invalid limits")
  let sender = pool.sender()
  let ticket = sender.try_submit("refresh") else panic("queue unavailable")
  let outcome = ticket.wait_until(monotonic_ns() + 1000000000u64) else {
    ticket.cancel()
    pool.join()
    return
  }
  assert outcome == Outcome.done
  pool.join()
}
```

Choose 1–256 workers, 1–65,536 pending slots and a 1–1,048,576 byte payload limit. Budget for both queued and running jobs. `try_submit` returns none if the payload exceeds that limit, the queue is full or admission is closed. A returned failure code completes that ticket and the worker takes the next job. The supervisor does not isolate process panics. Use process isolation for untrusted jobs.

A ticket supports multiple observers. `poll()` checks the terminal outcome without waiting. `wait_until(deadline_ns)` waits on a futex until the absolute monotonic deadline. A timeout leaves the job running. `ticket.cancel()` requests cancellation of one job. `sender.cancel()` stops admission and requests cancellation of all accepted jobs. Pending cancelled jobs skip the callback. Running handlers must poll their token and return an outcome. A completed outcome survives late cancellation.

`sender.close()` stops admission. `pool.join()` closes, drains and joins workers. Dropping the supervisor automatically cancels and joins. Use finite I/O timeouts and avoid waiting for work queued to your own saturated pool. In-process jobs end with the process. The optional [Redis jobs package](redis-jobs/README.md) supports delivery across processes.

### Shared job limits and deadlines

For a service handling variable-size inputs, use
`Supervisor.with_budget(workers, capacity, max_bytes, total_bytes, handler)`.
The last numeric argument sets a shared byte limit across all sender copies.
It counts pending and running payloads, including tentative reservations
during admission. A failed enqueue refunds its reservation. Completion
releases it before notifying ticket waiters. A cancelled job that is still
queued retains its reservation until a worker takes it.

For example, two workers, 32 pending slots, 1 MiB per job and 4 MiB total
allow at most four full-size payloads across the queue and handlers.
`sender.reserved_bytes()` exposes the current count. Budget separately for
thread stacks, queue storage, copies held by the producer, handler allocations
and other process memory.

`sender.try_submit_until(payload, deadline_ns)` takes an absolute
`std.time.monotonic_ns()` deadline. An already expired request gets no
ticket. A queued request that expires before dispatch receives
`Outcome.cancelled` when dequeued. Active handlers should poll
`token.should_stop()` at bounded intervals and use timeouts for blocking
I/O. This checks group cancellation, ticket cancellation and the deadline.
`requested()` checks only explicit cancellation. A handler that runs to
completion determines its own outcome. A timeout on `ticket.wait_until`
only ends that observer's wait.
