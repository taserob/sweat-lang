# Process capabilities: `Environment` and `Console` effects

`std.caps` provides two *separate* algebraic effects for process-adjacent
capabilities, so code can be granted exactly the access it names — never a
broad `io` capability:

| Effect | Operations |
| --- | --- |
| `Environment` | `lookup(name) -> Result[Option[String], EnvError]` |
| `Console` | `read_stdin(max_bytes) -> Result[Bytes, ConsoleError]`, `write_stdout(data) -> Result[USize, ConsoleError]`, `write_stderr(data) -> Result[USize, ConsoleError]` |

This mirrors the existing `Clock`, `Random`, `Logger`, `FileSystem` and
phased `Storage` effects in `std.caps` (see `docs/STORAGE_REPLAY.md` for the
storage-replay model built the same way).

## Errors and limits

`EnvError` — `invalid_name` (empty name, or a name containing NUL or `=`),
`too_large(name, limit)` (the value exceeded the handler's byte limit; the
value is not returned), `failed(message)` (fake-handler injected failure).

`ConsoleError` — `invalid_limit` (`read_stdin(0)`), `too_large(limit)`
(write payload over the handler's limit; nothing is written),
`os(code, message)` (underlying OS error from the real handler),
`failed(message)` (fake-handler injected failure).

Semantics that hold for both the real and fake handlers:

- `Environment` is lookup-only: there is no enumeration, setting, unsetting
  or scrubbing. An unset variable is `Ok(None)`; a set-but-empty variable
  is `Ok(Some(""))`. The `env_or(name, fallback)` helper returns the
  fallback only for the unset case.
- `read_stdin(max_bytes)` returns the *next chunk* of at most `max_bytes`
  bytes. An empty result is EOF; a short chunk is ordinary stream
  behaviour. The limit never silently truncates: call again to continue
  reading. `max_bytes == 0` is `ConsoleError.invalid_limit`.
- `write_stdout` / `write_stderr` write the whole payload or fail, and
  return the byte count on success. `console_write_stdout_line` /
  `console_write_stderr_line` append a newline. A payload over the
  handler's write limit fails with `too_large` before anything is written.

Default limits are `DEFAULT_MAX_ENV_VALUE_BYTES` (64 KiB per environment
value) and `DEFAULT_MAX_CONSOLE_WRITE_BYTES` (1 MiB per write); the
`*_bounded` handlers below take explicit limits.

## Handlers

Real (production, `io`):

- `with_real_environment[_bounded](...)` — installs only `Environment`,
  delegating to `std.env.var_opt`.
- `with_real_console[_bounded](...)` — installs only `Console`, reading
  stdin chunkwise from descriptor 0 and writing/flushing descriptors 1/2.
- `with_real_environment_console[_bounded](...)` — installs both in one
  `handle`. Prefer this for bodies needing both effects: the
  single-effect handlers cannot propagate each other's effects when
  nested.

Importing `std.caps` loads the environment support for real handlers.

Deterministic fakes (no `io`, for tests):

- `with_fake_environment(...)` against a `FakeEnv`: seed with
  `set(name, value)` (name-validated; the byte limit is enforced at
  lookup, as in the real handler), inspect with `peek` (direct fixture
  access applying no limit) and `lookups()` (the deterministic lookup
  record), and inject one failure with `fail_next_lookup()`.
- `with_fake_console(...)` against a `FakeConsole`: stdin is the fixture
  byte string from construction, consumed chunk by chunk; stdout and
  stderr are captured separately (`stdout_bytes()`, `stderr_bytes()`);
  `fail_next(op)` arms a one-shot failure for the next matching operation
  (`"read_stdin"`, `"write_stdout"` or `"write_stderr"`); `trace()` is the
  deterministic operation record.
- `with_fake_environment_console(...)` — both fakes in one `handle`.

In all cases the handlers are ordinary safe functions: callers need no
`unsafe` (the programs below build with `--forbid-unsafe`), and installing
a handler grants the body only the named effect.

## Separation is compiler-checked

An effect that is not handled — or is hidden — is a compile error
(`E0801`), before anything runs:

- calling an `Environment`-effect function from a context that does not
  handle `Environment`;
- passing an effectful lambda where a plain `fn() -> T` is expected, so
  the effect would be hidden from the caller;
- performing `Console.read_stdin` inside a function that does not declare
  the `Console` effect;
- giving an `Environment` body to `with_fake_console`, which handles only
  `Console`.

All four shapes are asserted rejected by `tests/test_process_caps.py`.

## Verified example

The following program is built and run by `tests/test_process_caps.py`
(native, and cross-built for AArch64 under QEMU) with
`--forbid-unsafe`. Its output is exactly:

```console
mode=test
captured:[stdin:pi
stdin:ng
]
process-caps-ok
```

```sweat
@forbid(unsafe)
@deny(unused_must_use)
module process_caps_example

use std.caps (Environment, Console, FakeEnv, FakeConsole, with_fake_environment_console, env_or, console_write_stdout_line)
use std.io (println)

fn txt(b: Bytes) -> String { String.from_bytes(b) }

fn main() io {
  let env = FakeEnv.new()
  let _ = env.set("MODE", "test")
  let con = FakeConsole.new(b"ping")
  let mode = with_fake_environment_console(env, con, fn() Environment, Console {
    var chunk = ""
    match perform Console.read_stdin(2usize) {
      .ok(b) { chunk = txt(b) }
      .err(_) { chunk = "error" }
    }
    let _ = console_write_stdout_line("stdin:" + chunk)
    match perform Console.read_stdin(2usize) {
      .ok(b) { chunk = txt(b) }
      .err(_) { chunk = "error" }
    }
    let _ = console_write_stdout_line("stdin:" + chunk)
    match env_or("MODE", "unset") {
      .ok(v) { v }
      .err(_) { "error" }
    }
  })
  println("mode={mode}")
  println("captured:[{txt(con.stdout_bytes())}]")
  println("process-caps-ok")
}
```

Run the whole suite (fake scenarios with inline `test` blocks and
`--check-leaks`, this example, the real handlers against a controlled
process environment and piped stdin with stdout/stderr asserted
separately, the `E0801` rejections above, and AArch64/QEMU runs when
`qemu-aarch64-static` is available) with:

```console
python3 tests/test_process_caps.py --compiler build/sweat-stage2
```
