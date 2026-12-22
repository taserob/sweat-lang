# Redis for Sweat

A synchronous [RESP2](https://redis.io/docs/latest/develop/reference/protocol-spec/) client for Linux x86-64 and AArch64. One client owns one nonblocking socket. Use a separate client per concurrent worker. [Pipelining](https://redis.io/docs/latest/develop/using-commands/pipelining/) lets one worker send many commands before waiting for replies.

## Quick start

Add a path dependency in your application's `sweat.json`. Adjust the path relative to the manifest.

```json
{
  "name": "redis_demo",
  "dependencies": { "redis": { "path": "../../packages/redis" } },
  "lints": { "unsafe": "forbid", "unused_must_use": "deny" }
}
```

Save this as `src/main.swt` and run it against a local Redis or Valkey server on port 6379.

```sweat
module redis_demo.main

use redis (Client, Command)
use std.io (println)

fn main() io {
  var db = Client.local(6379u32, 1500u64) else panic("connect failed")
  var batch: List[Command] = List.empty()
  batch.push(Command.new("PING"))
  batch.push(Command.new("ECHO").arg("hello"))
  let replies = db.pipeline(batch) else panic("exchange failed")
  for i in 0usize..replies.len() {
    match replies[i] {
      .simple(message) { println(message) }
      .bulk(value) { println(value) }
      .error(_) { panic("server rejected command") }
      _ { panic("unexpected reply") }
    }
  }
  let answer = db.execute(Command.new("GET").arg("example")) else panic("read failed")
  match answer {
    .null_bulk { println("key absent") }
    .bulk(value) { println("found {value.len()} bytes") }
    _ { panic("GET failed") }
  }
}
```

For a variable number of arguments, create a mutable command and call `command.push(value)` in a loop. Each argument is encoded as a length-prefixed bulk string, preserving NUL, CRLF and binary bytes. Treat returned strings as bytes until validated for your application.

For an authenticated connection, use `Client.unix_auth(path, uid, user, password, timeout_ms)`. The client checks the Linux socket peer UID against the expected service UID before sending any credentials. Supply the UID from trusted configuration and use a protected socket directory. Any process running as that account shares its privileges. Authentication runs over a plaintext local socket. The client accepts 1 to 256 username bytes and 1 to 4,096 password bytes. The caller owns and clears the password.

An unexpected UID returns `RedisError.peer`. A rejected AUTH returns `RedisError.authentication`. The client closes the socket on either failure.

## Reusable batches and connection pooling

The SDK includes the shared [session slots](../pool/README.md#session-slots)
package. If you copy this package separately, keep `pool` beside `redis`
so the relative dependency in `sweat.json` resolves.

Use `redis.pool` when concurrent workers share a bounded set of connections. A `Batch` validates and encodes its commands once. Workers can share the same immutable batch, and each exchange reads exactly one reply per command. The pool never stores the payload between checkouts.

```sweat
module redis_demo.main

use redis (Command, Batch, Reply, RedisError)
use redis.pool (Pool, PoolHandle)

fn start(path: String, uid: U32, ref password: Bytes) io fails RedisError -> Pool {
  Pool.unix_auth(path, uid, "reporter", password, 1500u64, 4usize)?
}

fn prepare() io fails RedisError -> Batch {
  var commands: List[Command] = List.empty()
  commands.push(Command.new("GET").arg("active-users"))
  commands.push(Command.new("GET").arg("orders"))
  Batch.compile(commands)?
}

fn read(handle: PoolHandle, ref batch: Batch) io fails RedisError -> List[Reply] {
  handle.run(batch, 250u64)?
}
```

Keep the pool owner alive and pass copies of `pool.handle()` to workers. The last two pool constructor arguments are the socket I/O timeout in milliseconds and a capacity from 1 through 64. All sessions open eagerly and must answer PING. Partial startup closes the sessions already opened.

* `Pool.unix_auth(path, uid, user, password, timeout_ms, capacity)` uses the same peer checks and [AUTH](https://redis.io/docs/latest/commands/auth/) as `Client.unix_auth` for each connection, including replacements. The pool keeps the username and endpoint.
* `Pool.unix(path, timeout_ms, capacity)` and `Pool.local(port, timeout_ms, capacity)` are for trusted local endpoints without authentication. Use separate pools for different Redis identities and trust boundaries.
* `handle.run(batch, wait_ms)` checks out one session, sends a pipeline and returns it automatically. To reuse a session across calls, use `handle.acquire(wait_ms)` followed by `lease.run(batch)` or `lease.transaction(batch)`. Release it with `lease.release()` or let it leave scope. `lease.discard()` retires it. Checkout waits on a futex, with a wait budget of 0 through 3,600,000 ms. Zero tries once. Socket I/O has a separate deadline.
* Inspect `handle.stats()` for capacity, idle, leased, waiting and closed state. An ambiguous exchange retires its session. If none remain, checkout returns `RedisError.closed`. The owner can replenish missing sessions with `pool.replenish(password)`, passing `b""` for unauthenticated connections. Successful replacements survive a partial replenishment failure. Closing or dropping the owner wakes waiters and closes idle sockets. Active leases finish and close when returned.

### Command and transaction safety

Pooled sessions expose only prevalidated batches. The following standard command names are accepted, case-insensitively. Use a dedicated client for other supported commands. Use trusted servers with standard command mappings and application-controlled command names.

| Family | Commands |
| --- | --- |
| Basic | PING, ECHO, GET, SET, SETNX, GETDEL, GETEX, MGET, MSET, MSETNX |
| Keys and counters | DEL, UNLINK, EXISTS, TYPE, STRLEN, INCR, DECR, INCRBY, DECRBY, APPEND, EXPIRE, PEXPIRE, PERSIST, TTL, PTTL |
| Hashes | HGET, HSET, HMGET, HGETALL, HDEL, HINCRBY, HEXISTS, HLEN, HSETNX |
| Lists and sets | LPUSH, RPUSH, LPOP, RPOP, LRANGE, LLEN, SADD, SREM, SCARD, SISMEMBER, SMEMBERS |
| Sorted sets | ZADD, ZREM, ZCARD, ZSCORE, ZRANGE, ZINCRBY |

`handle.transaction(batch, wait_ms)` uses [MULTI and EXEC](https://redis.io/docs/latest/develop/using-commands/transactions/). The client first waits for MULTI to succeed. It then sends the commands and EXEC together, validates every queue acknowledgement and checks the EXEC array length. Both exchanges share one I/O deadline and one set of reply limits, including the initial MULTI acknowledgement. Allow two additional commands, two arguments and 29 request bytes for transaction framing.

* `RedisError.queue(i)` identifies the first failed queue operation when the server confirms EXECABORT. Indices start at zero.
* `RedisError.command(i)` identifies the first server error, including an error nested in an array. Other commands can still succeed. Redis does not roll back successful writes after an execution error. Use `Client.pipeline` for individual replies when the application needs partial results.
* `RedisError.transaction` signals a refused MULTI or an unexpected EXEC error. The pool retires that connection. A malformed reply, timeout or disconnection can leave the operation's outcome uncertain. There are no automatic retries.

## Connection and failure behavior

* `Client.unix("/run/redis/redis.sock", 1500u64)` uses an absolute filesystem path up to 107 bytes. Prefer a socket under a directory controlled by the service. `Client.local(port, timeout_ms)` connects to IPv4 loopback only. Both transports are plaintext. Use a trusted local endpoint or an authenticated TLS tunnel for remote services.
* Choose a timeout from 1 to 3,600,000 milliseconds. Connection setup and each batch have separate time budgets. All socket I/O within a batch shares one monotonic deadline, including partial writes and fragmented replies. CPU time for validation, encoding and decoding can extend total elapsed time.
* When a pipeline fills the socket's send buffer, the client can read early replies while waiting to finish the write. This keeps large requests moving even when the server waits for a previous response to drain. The client can buffer up to 8 MiB of early replies in a separate allocation. It parses integer replies and length headers directly in scratch.
* Keep command names under application control. The client rejects common protocol and connection mode changes including HELLO, CLIENT, MONITOR and subscription commands. Each accepted command must produce exactly one RESP2 reply. Cluster redirects, push messages, subscription streams and RESP3 are unsupported. Use a dedicated client for connection-specific state and manual transaction control.
* `Reply` variants are `.simple(String)`, `.error(String)`, `.integer(Int)`, `.bulk(String)`, `.null_bulk`, `.array(List[Reply])` and `.null_array`. A server error occupies its original slot. Inspect every reply. Treat server messages as untrusted and potentially sensitive. Pipelining provides no atomicity.
* `RedisError.invalid` and request-side `.limit` reject the entire batch before transmission. A socket error `.socket(errno)`, `.timeout`, unexpected EOF `.closed`, malformed frame `.protocol` or reply-side `.limit` closes the connection. `db.is_open()` reveals the local state. It does not probe peer liveness. Some commands may already have executed when an exchange fails. The client never retries automatically.
* Scratch storage starts at 16 KiB and grows geometrically. The client wipes used scratch bytes between requests and replies. Caller-owned arguments and replies retain their contents. Call `db.trim()` after a large batch to release excess capacity. `db.close()` is idempotent and also runs at scope exit. The library uses internal unsafe operations for Linux sockets and bounded buffer access. Its public API is safe.

## Limits

| Resource | Maximum per batch |
| --- | ---: |
| Encoded request and received reply stream, each including framing | 8 MiB |
| Commands | 4,096 |
| Request arguments including command names | 65,536 |
| Reply nodes including arrays and top-level replies | 65,536 |
| Nesting depth below the top-level reply | 32 |
| Simple string, error, integer or length line, excluding prefix and CRLF | 4,096 bytes |
| Command name | 128 printable non-space ASCII bytes |

Limits cover wire bytes and node counts. Budget additional memory for application data and decoded replies. A server announcing a long body must supply the data before the client materializes that value.

## Verification

From the repository root run the local socket tests with

```sh
build/sweat-stage2 test packages/redis --race
build/sweat-stage2 test packages/redis --sanitize
python3 tests/test_redis.py --compiler build/sweat-stage2
python3 tests/test_redis_pool.py --compiler build/sweat-stage2
```

The fixture sends deliberately fragmented and malformed responses, tests read and write deadlines, and checks batch ordering and binary values. The suite runs leak-check and optimized builds. If available, it starts a private Redis or Valkey process with persistence and TCP disabled. Pass `--server /path/to/redis-server` to choose the binary. Add `--aarch64` to repeat with QEMU.

With a server installed, `--bench` measures release-mode throughput for batches of 1 and 128 PINGs and 128 EXISTS commands on a Unix socket. Each sample validates 4,096 replies. The report uses five samples following a warmup and includes client heap allocations during each exchange. Command construction is outside the timed region.

The pool suite verifies denied MULTI, failed queueing and execution, malformed transaction replies, descriptor cleanup, authentication, shutdown and eight workers sharing two sessions. Its optional `--bench` compares direct pipelines with prepared batches including checkout and return. The inline race and sanitizer checks exercise the wait protocol without a server.
