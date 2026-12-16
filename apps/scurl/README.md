# scurl

Stream one HTTP or HTTPS request to standard output or a file. The shared
[download package](../../packages/download) reads the socket in 64 KiB
blocks, uses `std.tls` for zero-libc TLS 1.3 HTTPS, parses headers with
`std.http`, and writes without waiting for EOF.

```sh
./build/sweat-stage2 build apps/scurl --release --strip --no-cache --human -o build/scurl
build/scurl -L -f --max-redirs 4 -m 60 http://localhost:8000/data
build/scurl -C - -o data http://localhost:8000/data
```

* `-o FILE` or `--output FILE` replaces a file. Use `-` for stdout.
* `-L` or `--location` follows 301, 302, 303, 307 and 308 redirects.
  `--max-redirs N` caps hops at 20 by default.
* `-f` or `--fail` rejects HTTP errors before opening output. Otherwise
  4xx and 5xx bodies stream normally.
* `-C -` or `--continue-at -` resumes from the local file size.
* `--connect-timeout SEC` limits TCP connection time. `-T SEC` or
  `--timeout SEC` sets both connect and idle read limits (30 seconds
  each by default). `-m SEC` or `--max-time SEC` applies one deadline
  across connections and socket reads, including redirects. Use positive
  whole seconds. DNS has separate resolver timeouts. Blocking output and
  DNS calls can finish after the deadline.
* `-X METHOD` / `--request METHOD`, `-H 'Name: Value'` / `--header`, `-d BODY` / `--data BODY`:
  custom HTTP method, request headers and request body.
* `-I` / `--head`, `-i` / `--include`, `-s` / `--silent`, `-S` / `--show-error` (including combined `-fsSL`).
* `--compressed`: request and stream-decompress gzip responses.
* `--http2` (ALPN `h2` over TLS 1.3) and `--http2-prior-knowledge` (`h2c`): RFC 9113/7541 HTTP/2 framing with HPACK.
* `-4` / `--ipv4`, `-6` / `--ipv6`: restrict address family (dual-stack by default).
* `--cacert FILE` and `-k` / `--insecure`: custom trust anchor PEM bundle or skip TLS verification.
* `--help` and `--version` print information. Failures exit 1.

## Shared limits with sget

HTTP/1.0, HTTP/1.1 (with keep-alive connection reuse across redirects), RFC 9113
HTTP/2 (`h2` / `h2c`), and zero-libc TLS 1.3 HTTPS over IPv4 and IPv6. Supports
gzip `--compressed` streaming decompression, Content-Length, chunked and EOF
framing. No proxy, authentication, interim responses or retries. Header limits
are 128 fields, 8 KiB per line and 64 KiB total. Relative redirects use lexical
path normalization and preserve the request scheme.

Resuming a nonempty file requires a 206 with a matching start offset,
known total and end at the final byte. Content-Length, when present,
must agree. An ignored request or 416 fails before append. A matching
range cannot verify that the remote resource is unchanged. Resume only
with a known matching prefix. Interrupted transfers leave written bytes
in place. The package uses Linux openat for append, exclusive creation
and refusal to follow final symlinks. Both app entry points forbid unsafe.

## Verification and timings

Build [sget](../sget) too, then run `python3 tests/test_download_cli.py`
from the repository root. Add `--bench` for timings. The loopback server
checks binary data, pipe backpressure, delivery before EOF, redirects,
timeouts, truncation, HTTP errors and range validation. The test compares
with curl and includes GNU wget for successful transfers when available.

One Linux x86-64 run, seven launches per cell, median elapsed time to
/dev/null including process startup. The separate slow pipe test sampled
Linux VmHWM after 31 MiB. GNU wget was unavailable on this host.

| Client | 5 bytes | 32 MiB | Peak RSS sample |
| --- | ---: | ---: | ---: |
| curl | 6.704 ms | 13.648 ms | 10,208 KiB |
| scurl | 0.819 ms | 15.531 ms | 340 KiB |
| sget | 0.589 ms | 17.487 ms | 344 KiB |

Both Sweat tools completed the small request faster. Curl completed the
large transfer faster. Server scheduling and machine load affect these
local results.
