# `sql` — Unified Typed SQL Facade for Sweat

100% `@forbid(unsafe)`, `@deny(unused_must_use)`, zero-libc SQL facade providing a single backend-agnostic `Db` algebraic effect across `std.sqlite`, PostgreSQL (`PostgresWireAdapter` + optional `packages/postgres` client integration), and deterministic in-memory `MockDb`.

## Features

- **`pub effect Db`** — Pure capability effect (`query`, `execute`, `begin`, `commit`, `rollback`) so application logic is database-agnostic and testable without I/O.
- **Typed Values & Rows** — `SqlValue` (`Null`, `Int`, `Float`, `Text`, `Blob`, `Bool`), `SqlParam`, `SqlColumn`, `SqlRow` with both indexed (`int_at`, `text_at`, `opt_text_at`, ...) and named (`int`, `float`, `text`, `blob`, `bool`, `opt_*`) column accessors.
- **Injection-Safe `SqlQuery`** — Strictly separates static SQL fragments from bound parameters:
  - Template builder (`SqlQuery.builder()`, `.push_sql(...)`, `.push_int(...)`, `.push_in_ints(...)`) and `SqlQuery.from_template(fragments, params)` ready for future `sql"..."` tagged template lowering.
  - Placeholder mode (`SqlQuery.raw("SELECT ... WHERE id = ?")` + `.bind_*`) with lexer-aware `?` -> `$1..$N` rewriting that skips single quotes, double quotes, dollar-quoted strings, and SQL comments.
- **Scoped & RAII Transactions** — `with_tx` / `with_tx_checked` commit on `Result.ok` and roll back cleanly on `Result.err` (including nested savepoints), plus move-only `SqliteTxGuard` with automatic drop-time rollback.
- **Backends**:
  - `SqliteDb` (`with_sqlite`) backed by zero-libc `std.sqlite` + `std.safe.SafeSql` (in-memory and on-disk).
  - `PostgresWireAdapter` (`with_postgres_wire`) implementing safe PostgreSQL v3.0 extended-query framing/decoding, OID-typed row conversion, bytea hex codec, SQLSTATE error mapping, and `packages/postgres` wire compatibility. Enable `--features postgres` to activate direct `postgres.Client` / `postgres.Query` / `postgres.Results` bridge helpers in `sql.postgres_client`.
  - `MockDb` (`with_mock_db`) deterministic in-memory effect handler recording SQL, bound parameters, and transaction lifecycle traces.

## Verification

```bash
./build/sweat-stage2 check packages/sql --forbid-unsafe --no-cache
./build/sweat-stage2 lint packages/sql --no-cache
./build/sweat-stage2 safety-audit packages/sql --strict
./build/sweat-stage2 test packages/sql --check-leaks --no-cache
```
