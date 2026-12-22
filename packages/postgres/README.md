# PostgreSQL for Sweat

A native, zero-libc client for local PostgreSQL servers on Linux x86-64 and AArch64. It uses PostgreSQL's [extended query protocol](https://www.postgresql.org/docs/current/protocol-flow.html) and [SCRAM-SHA-256](https://www.postgresql.org/docs/current/sasl-authentication.html). No libpq installation is required.

## Parameterized queries

Add a path dependency to your application's `sweat.json`, adjusting the path relative to that manifest.

```json
{
  "name": "sales",
  "dependencies": { "postgres": { "path": "../../packages/postgres" } },
  "lints": { "unsafe": "forbid", "unused_must_use": "deny" }
}
```

Pass the server's expected Linux UID from trusted configuration. Supply the database password as a byte buffer from your secret store.

```sweat
module sales

use postgres (Client, Query, Results, PgError)

pub fn open(uid: U32, ref password: Bytes) io fails PgError -> Client {
  Client.unix("/run/postgresql/.s.PGSQL.5432", uid, "reporter", "shop", password, 5000u64)?
}

pub fn totals(inout db: Client, region: String, since: String) io fails PgError -> Results {
  var q = Query.new("SELECT day, SUM(amount) AS total FROM sales WHERE region = $1 AND day >= $2::date GROUP BY day ORDER BY day")
  q.bind(region)
  q.bind(since)
  db.query(q)?
}
```

Each query runs one SQL statement. The client sends Parse, Bind, Describe, Execute and Sync in one batch. Supply values in placeholder order. Use `q.bind_null()` for SQL NULL. Identifiers and SQL syntax must come from trusted application code. Bind parameters represent values only.

`Results.columns` contains each column's `name` and PostgreSQL type `oid`. Each row in `Results.rows` has a `values` list of `Option[String]` in the same order. A NULL is `Option.none`, while an empty string is `Option.some("")`. All parameter and result formats are text. `Results.command` holds the server's completion tag, for example `SELECT 3`. Results own their data across subsequent queries.

Use `result.column_index("total")` to resolve a column once before iterating rows. It returns a zero-based `Option[USize]` and requires an exact, unique match. Missing and duplicate names both yield `Option.none`. Give duplicate columns distinct SQL aliases to address them by name.

## Authentication and transport

* Use an absolute Unix socket path up to 107 bytes in a trusted directory. Before sending startup data, the client checks the socket peer's UID using Linux SO_PEERCRED. Configure the expected UID independently of the socket path. This check authenticates an operating system account. Other processes running as that account share its privileges.
* Configure PostgreSQL for SCRAM-SHA-256 on this connection. The client requires a fresh random nonce, an extended server nonce, a canonical salt of 8 to 64 bytes, and 4,096 to 32,768 iterations. It verifies the server proof using a constant-time comparison. It rejects passwordless, cleartext and MD5 requests.
* User and database names must be 1 to 63 bytes. Passwords must contain 1 to 256 printable ASCII bytes. The client supports the subset unchanged by SASLprep. The password remains caller-owned. Clear sensitive mutable bytes with `std.pqc.secure_zero` after use and avoid logging credentials or result values.
* This client uses local sockets without transport encryption. It does not implement TCP, TLS, channel binding, COPY, asynchronous notifications, binary parameters or streaming cursors. The client requests UTF8 and rejects encoding switches. User and database names, SQL and bound values must be valid UTF-8 without NUL bytes. Malformed UTF-8 in returned column names, values or command tags closes the connection with `PgError.protocol`.

## Failures and resource limits

Reuse one client per concurrent worker. The timeout argument is in milliseconds from 1 through 3,600,000. Startup and each query have separate monotonic time budgets covering socket I/O, including partial reads and writes. SCRAM key derivation also checks the startup deadline every 128 iterations. Encoding, decoding and operating system scheduling may extend the wall time.

* `PgError.peer` and `.authentication` reject the handshake. Local validation errors `.invalid` and request-side `.limit` send no query bytes.
* `.database(code)` reports the server's five-character SQLSTATE after draining to ReadyForQuery. The client omits error text that might include sensitive values. Check `db.transaction()` for `Transaction.idle`, `.active` or `.failed`. A failed explicit transaction generally needs a ROLLBACK before further work.
* An invalid protocol response, reply-side limit, socket error, timeout or premature EOF closes the connection. `db.is_open()` reports local state. A statement might have executed before an exchange failed. The client performs no automatic retry.
* Startup messages are bounded to 64 KiB per server response stage. SQL text is limited to 1 MiB and 4,096 parameters. Requests and reply streams each have an 8 MiB wire limit including framing. Decoded results are limited to 512 columns, 65,536 rows and 262,144 cells. Budget separate memory for the returned data. Limit large queries in SQL.
* The client wipes its used scratch bytes and keeps capacity for subsequent queries. Call `db.trim()` to shrink back to 16 KiB after an unusually large result. `db.close()` is idempotent and also runs at scope exit. Socket syscalls and bounded scratch access use internal unsafe code. Applications can forbid unsafe operations.

## Connection pooling

The SDK includes the shared [session slots](../pool/README.md#session-slots)
package. If you copy this package separately, keep `pool` beside `postgres`
so the relative dependency in `sweat.json` resolves.

`postgres.pool` opens a fixed number of authenticated connections. Keep the owner alive in the service and pass copies of `pool.handle()` to workers.

```sweat
use postgres (Query, Results, PgError)
use postgres.pool (Pool, PoolHandle)

pub fn start_pool(uid: U32, ref password: Bytes) io fails PgError -> Pool {
  Pool.unix("/run/postgresql/.s.PGSQL.5432", uid, "reporter", "shop", password, 5000u64, 4usize)?
}

pub fn report(handle: PoolHandle, region: String) io fails PgError -> Results {
  var lease = handle.acquire(250u64)?
  var query = Query.new("SELECT day, amount FROM sales WHERE region = $1 ORDER BY day LIMIT 100")
  query.bind(region)
  let result = lease.query(query)?
  lease.release()?
  result
}
```

* The last two arguments to `Pool.unix` are the per-connection timeout in milliseconds and the number of sessions, from 1 through 64. Startup authenticates each session in sequence and cleans up on partial failure. The pool keeps no password.
* `handle.acquire(wait_ms)` returns an exclusive lease. Zero tries once. A saturated pool waits on a futex until a connection becomes available, the timeout expires, or the pool closes. `handle.stats()` reports capacity, idle, leased, waiting and closed counts or state. No pool mutex is held during socket I/O.
* Explicit `lease.release()` or scope exit rolls back unfinished transactions, then runs [DISCARD ALL](https://www.postgresql.org/docs/current/sql-discard.html) before making a session available. Cleanup may wait for each command's I/O deadline. Explicit release lets callers observe a reset error. A successful user query may already have committed even when reset fails. Never blindly replay it.
* A failed reset retires the descriptor. Use `lease.discard()` to retire a session deliberately. If no sessions remain, acquisition fails with `PgError.closed`. The owner can call `pool.replenish(password)` to replace missing sessions with freshly authenticated ones. An error during replenishment preserves healthy sessions and successful replacements.
* Closing or dropping the owner wakes blocked workers, closes idle connections, and prevents new leases. Outstanding leases can finish and are closed when returned. Use separate pools for different roles and trust boundaries.

## Versioned migrations

Use a dedicated database client and a trusted migration role separate from the application role. The migration role must be able to create its history schema and alter the application objects. Pass the complete ordered history on each deployment.

```sweat
use postgres (Client, PgError)
use postgres.migrations (Migration, migrate)

pub fn upgrade(inout db: Client) io fails PgError -> USize {
  var plan: List[Migration] = List.empty()
  var sales = Migration.new(1, "sales", "CREATE TABLE public.sales (day date, region text, amount numeric)")
  sales.add("CREATE INDEX sales_region ON public.sales (region, day)")
  plan.push(sales)
  plan.push(Migration.new(2, "currency", "ALTER TABLE public.sales ADD COLUMN currency text"))
  migrate(inout db, plan)?
}
```

Each migration has a consecutive version starting at 1, a name and one or more single-statement SQL steps. Use schema-qualified application objects. The runner sets the local search path to `pg_catalog, pg_temp`. Begin each step with CREATE, ALTER, DROP, TRUNCATE, INSERT, UPDATE, DELETE, MERGE, COMMENT, GRANT, REVOKE or WITH. Leading whitespace is allowed. Keep transaction and session control outside the plan. Supply only reviewed SQL from trusted sources. Keyword checks provide no sandbox for SQL or user-defined functions.

`migrate` refuses to join a caller's transaction. It opens a READ COMMITTED transaction, takes a [transaction-scoped advisory lock](https://www.postgresql.org/docs/current/explicit-locking.html#ADVISORY-LOCKS) on the pair `(1701602657, 1937204580)`, and validates the owner and grants on `sweat_migrations.history`. Keep this schema private to the migration role. `PgError.owner` indicates an unexpected owner, schema creation grants to other roles, or unsafe history table settings or grants. Grants to other roles on the table or individual columns may only allow `SELECT`.

Recorded versions and names must match the supplied prefix. Each history digest is SHA-256 of the concatenated lowercase SHA-256 hexadecimal digests of the exact SQL steps in order. A changed or missing migration fails with `PgError.history(version)`. Add a new migration for corrections. The runner accepts up to 1,024 versions, 128 bytes per name, 4,096 total steps and 8 MiB total SQL.

All pending steps and history inserts commit together. Success returns the number of newly applied versions, including zero for an unchanged plan. An error rolls back pending transactional changes. Lost connectivity during COMMIT leaves the outcome uncertain. Reconnect and check the history. Use transactional operations only. Sequence advances and external effects such as file writes may survive rollback. Operations PostgreSQL forbids in a transaction, including CREATE INDEX CONCURRENTLY, require separate handling.

## Verification

From the repository root, run

```sh
build/sweat-stage2 test packages/postgres --race
build/sweat-stage2 test packages/postgres --sanitize
python3 tests/test_postgres.py --compiler build/sweat-stage2
```

The inline test exercises the wakeup path when the last session disappears. The local protocol fixtures check cleanup after partial pool startup, reject invalid session resets, verify the SCRAM transcript independently, check the separation of SQL and bound values, fragment responses, and send malformed or oversized messages. The test builds leak-check and optimized executables. Add `--aarch64` for an AArch64 release run under QEMU.

When `initdb` and `postgres` are available, an unprivileged test run starts an isolated temporary cluster with TCP disabled. Choose the server explicitly with `--bindir /path/to/postgresql/bin`. The optional `--bench` reports median throughput across five 1,000-query samples following a warmup. It uses a single authenticated connection and checks each result. Live tests cover concurrent checkout, transaction and session cleanup, descriptor counts, serialized migrations, ownership checks, history drift, and rollback of a multi-version plan. They never connect to an existing database.
