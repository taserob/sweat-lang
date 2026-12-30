# `sreq` — Sweat Native Zero-Libc API Workbench

**`sreq`** is Sweat's native, zero-libc, `@forbid(unsafe)` Postman-like API Workbench: CLI runner, CI regression & snapshot suite, `curl` / `std.web.App` test exporter, and zero-Electron local `sweat-web` browser UI backed by `.scfg` collections.

## Build & Verify

```sh
./build/sweat-stage2 check apps/sreq
./build/sweat-stage2 lint apps/sreq
./build/sweat-stage2 safety-audit apps/sreq --strict
./build/sweat-stage2 test apps/sreq --check-leaks --report-allocs
./build/sweat-stage2 build apps/sreq --release --strip --forbid-unsafe -o build/sreq
```

## Subcommands

- **`sreq init [dir]`** — Scaffolds starter `api.scfg` and `env/local.scfg` without overwriting existing files or following symlinks.
- **`sreq list <collection.scfg> [--env FILE] [--env-file .env] [--var K=V] [--tag TAG] [--json]`** — Lists requests, methods, resolved secret-redacted URLs, tags, and expectation counts.
- **`sreq run <collection.scfg> [request_name] [options]`** — Runs one or all requests in order with chained `extract` variables, `expect` assertions, timings, byte summaries, `--junit FILE`, `--save-snapshot FILE`, `--diff-snapshot FILE`, `--block-private`, `--allow-host HOST`, and `--max-bytes N`.
  - Exit codes: `0` pass, `1` request/assertion/snapshot diff failure, `2` parse/usage/security error.
- **`sreq send <METHOD> <URL> [-H K:V] [-d BODY] [--json-body JSON] [--bearer TOKEN] [--block-private] [--allow-host HOST] [--max-bytes N] [--json]`** — Single-shot HTTP request mode.
- **`sreq export <collection.scfg> [request_name] --format curl|sweat-test [--env FILE] [--export-out FILE]`** — Exports secret-redacted POSIX-quoted `curl` commands or zero-socket Sweat `std.web.App` (`test_get`/`test_post_json`/`test_request`) contract tests.
- **`sreq ui <collection.scfg> [--env FILE] [--design FILE] [--preset NAME] [--host 127.0.0.1] [--port N] [--allow-remote]`** — Launches the local `sweat-web` Workbench with strict CSP, signed double-submit CSRF protection, design-token theming, auto-escaped HTML rendering, and mandatory secret redaction.

## `.scfg` Collection Format

Collections use `std.scfg` (whitespace-insensitive, Git-diffable, supporting `@extends`, `@ref`, and `@env`):

```scfg
@extends "env_local.scfg"

request "login" {
  method POST
  url "/auth/login"
  tags ["auth"]
  timeout_ms @env.timeout_ms
  json { username "{{username}}" password "{{login_password}}" }
  extract { token "$.token" }
  expect {
    status 200
    max_ms 500
    json { "$.user" "{{username}}" }
  }
}

request "profile" {
  method GET
  url "/api/profile"
  auth { bearer "{{token}}" }
  expect {
    status_in [200, 201]
    header { "Content-Type" "application/json" }
    body_contains "{{username}}"
  }
}
```

## Security-by-Default Guarantees

- **Zero libc, `@forbid(unsafe)`, `"unused_must_use": "deny"`** (`0 PT_INTERP`, `0 RWX`, NX `PT_GNU_STACK`).
- **URL & Header Hygiene**: `http://`/`https://` only; rejects CR/LF/NUL header injection, embedded credentials, and control characters.
- **SSRF & Redirect Hardening**: `--block-private` enforces `std.safe.SafeUrl.parse_public` + DNS `SafeUrl.verify_ip` on every hop; `--allow-host` allowlists target hosts; redirects are off by default, bounded, and strip `Authorization`/`Cookie`/`X-Api-Key`/`Proxy-Authorization` across origins.
- **Symlink Confinement**: File reads and atomic writes (`init`, `--env-file`, `--junit`, `--save-snapshot`, `--export-out`, `--design`) reject leaf and ancestor symlinks via kernel `openat2` (`std.fs.Directory`).
- **Automatic Secret Redaction**: Masks `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Proxy-Authorization`, and all `secrets`/`auth`/`--bearer` values across CLI, `--json`, snapshots, JUnit, exports, and UI HTML.
- **Local UI Hardening**: Refuses non-loopback `--host` unless `--allow-remote` is passed; strict CSP + `nosniff` + `X-Frame-Options: DENY` + `std.web.csrf_guard` + auto-escaped `sweat_web.html.HtmlBuf`.
