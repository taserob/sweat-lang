# Project templates

`sweat init --list-templates` prints the built-in projects. Use
`sweat init DIR --template NAME` to create one, or omit `DIR` to initialize the
current directory. `--template=NAME` also works. Every explicit template sets
`unsafe` to `forbid` and `unused_must_use` to `deny`. These projects need no
external packages or downloads.

| Template | Starter | Entry file |
| --- | --- | --- |
| `hello` | Hello world with strict lints | `src/main.swt` |
| `cli` | Bounded parallel reduction with command-line arguments and tests | `src/main.swt` |
| `lib` | Public function over a borrowed list with unit tests | `src/lib.swt` |
| `service` | Concurrent loopback HTTP health endpoint and route tests | `src/main.swt` |

Plain `sweat init` keeps the original hello-world manifest and greeting.

## Concurrent CLI

```sh
sweat init squares --template cli
sweat test squares
sweat build squares --release --strip -o ./sum-squares
./sum-squares 10000
```

The program sums the squares from 1 through the requested count. It prints
`333383335000` for the default count of 10000. Counts below 4096 run in the
calling thread. Larger counts use four workers through
`std.thread.parallel_for`. The upper limit of 1000000 keeps the result within
a signed 64-bit integer. Invalid input exits with status 2.

## Library

```sh
sweat init ranges --template lib
sweat check ranges
sweat test ranges
```

The generated `bounds` function returns an optional pair containing the
minimum and maximum integers in a borrowed list. Tests cover empty input
and a mix of positive and negative values. A consumer can add the package
with `sweat add ranges --path ../ranges` and import `use ranges (bounds)`.

## Local HTTP service

```sh
sweat init health --template service
sweat test health
sweat build health --release --strip -o ./health-server
./health-server 8080
```

From a second terminal run `curl http://127.0.0.1:8080/health`. The response is
`{"status":"ok"}`. Supply port 0 to let the OS choose a free port and read the
URL from stdout. Stop the process with Ctrl+C.

The service binds only to IPv4 loopback and serves plaintext HTTP through
four workers. It caps headers at 32 entries and 8192 bytes, request bodies
at 4096 bytes, keep-alive at 16 requests, and socket I/O timeouts at five
seconds. Add appropriate transport security, authentication and operational
controls before exposing a service to a network.

## File safety

The initializer rejects parent traversal and symlinks along the destination
path. It creates files exclusively, preserves an existing regular
`.gitignore`, and refuses to replace an existing `sweat.json`, `src/main.swt`
or `src/lib.swt`. Newly created directories can remain after a failed
initialization. Package names are sanitized into module identifiers.
Reserved words such as `module` receive an `app_` prefix.

Run `python3 tests/test_templates.py --compiler ./build/sweat-stage2` for the
full suite. Its HTTP test opens an ephemeral loopback listener. Use
`--skip-listener` only when local sockets are unavailable.
