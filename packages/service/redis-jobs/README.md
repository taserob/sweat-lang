# Distributed jobs

The optional `redis_jobs` package coordinates independent Linux workers through [Redis or Valkey](../../redis/README.md). It supports bounded admission, delayed retries, lease renewal, recovery after a worker disappears and a dead-letter queue. Use one Redis client per worker.

Add both dependencies to your application's `sweat.json`, adjusting paths relative to that file.

```json
{
  "dependencies": {
    "redis": { "path": "../../packages/redis" },
    "redis_jobs": { "path": "../../packages/service/redis-jobs" }
  }
}
```

The following example processes one available job. A producer supplies stable IDs. A consumer chooses the outcome for each delivery.

```sweat
module jobs_example.main

use redis (Client)
use redis_jobs (Queue, Job, Decision, Step)
use std.io (println)

fn handle(job: Job) io -> Decision {
  if job.payload.is_empty() { return Decision.dead }
  if job.attempt == 1 { return Decision.retry(500u64) }
  println("processed {job.id}")
  Decision.done
}

fn main() io {
  var db = Client.unix("/run/redis/redis.sock", 1000u64) else panic("connect")
  let queue = Queue.new("inventory", 10000, 3, 30000) else panic("settings")
  queue.push(inout db, "refresh-001", "stock") else panic("enqueue")
  let step = queue.work_one(inout db, handle) else panic("poll")
  if step == Step.retried { println("scheduled a retry") }
}
```

## Consumer loop

Call `work_one` repeatedly while the worker is accepting work. Back off on `Step.idle` to avoid busy polling. Each call checks at most one job. Polling waits for the Redis round trip, and returns immediately when nothing is due. A successful handler returns `Decision.done`. Use `Decision.retry(delay_ms)` for temporary failures and `Decision.dead` for permanent failure. The worker receives `Step.completed`, `Step.retried` or `Step.dead`. Check a shutdown signal between polls. Complete or release the current job before disposing the connection.

For longer operations, use `queue.claim(inout db)` directly. A `.job(job)` claim carries an opaque lease token. Call `queue.renew(inout db, job)` before it expires and `queue.finish(inout db, job, decision)` when done. A missing or expired lease produces `QueueError.stale`. Stop processing on ownership loss. If an attempt expires without an acknowledgement, another worker can claim the same job. On the final attempt, the next poll moves the expired job to dead letters and returns `.exhausted` or `Step.dead` without invoking another handler.

Use `queue.counts(inout db)` for active and dead counts. Active includes scheduled and leased jobs. Inspect the oldest dead letter with `queue.peek_dead(inout db)`, then explicitly `redrive` to reset attempts or `discard` to remove it. Both operations require that exact dead-letter generation. Restrict this capability to authorized operators.

## Delivery and operational limits

- Handlers can run more than once, including concurrently after lease expiry. Make side effects idempotent using the stable job ID. A duplicate ID is rejected while active or dead. After completion or discard it can be reused. Keep an independent transaction log if duplicate prevention must outlive completion.
- A transport error can mean a command executed but its reply was lost. The client never replays ambiguous operations automatically. Reconnect and reconcile the job using application records. Keep external state changes conditional on current ownership where possible.
- Names and IDs accept 1–128 ASCII letters, digits, dots, underscores or hyphens. Payloads are binary strings of up to 1 MiB. Capacity is 1–1,000,000 jobs including dead letters. Set limits against available memory. The first enqueue fixes capacity, maximum attempts (1–1,000) and lease (1–86,400,000 ms) for that queue. All clients must agree. Use a new name to change settings. Retry delays range from zero to one day.
- A [fixed Lua script](https://redis.io/docs/latest/develop/programmability/eval-intro/) executes each transition atomically. Client values travel separately in argument slots. The queue uses server [TIME](https://redis.io/docs/latest/commands/time/) for leases. Maintain a stable server clock. Delivery order follows due time with job ID as the tie breaker. The client uses EVALSHA with an EVAL fallback on a script cache miss.
- Use a dedicated, trusted single-server endpoint with persistence suited to your recovery needs, sufficient headroom and no key eviction. Server data loss or manual key edits can break queue guarantees. Redis scripts provide isolation but do not roll back a partially executed script on a server command error. Reserve the full `sweat:jobs:<name>:` key namespace. Restrict access to the application and queue operators. Keep payloads free of credentials. Use a protected Unix socket or a local authenticated tunnel for remote deployment. The Redis client speaks plaintext to its local endpoint.

## Verify

```sh
python3 tests/test_redis_jobs.py --compiler build/sweat-stage2 --server /path/to/valkey-server --aarch64
```

The test starts a temporary instance with TCP and persistence disabled. It exercises lease expiry, stale acknowledgements, delayed retry, redrive, discard, script cache recovery and four independent consumer processes. Omit `--aarch64` to run just the native leak-check and release builds. Without a local Redis or Valkey binary the test reports a compile-only run.
