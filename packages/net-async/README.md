# `net_async` — Zero-Libc Async Networking & Modern Protocol Suite

`packages/net-async` is Sweat's zero-libc, 100% `@forbid(unsafe)`, `"unused_must_use": "deny"` asynchronous networking and protocol suite built directly on top of `packages/fibers`, `std.tls`, `std.pqc`, `std.net`, `std.dns`, `std.safe`, and `std.uring`.

## Modules

| Module | Key Types & Functions | Highlights |
|---|---|---|
| `net_async.tls` | `FiberTlsStream`, `FiberTlsListener`, `AsyncStream`, `spki_sha256_from_cert_der` | Non-blocking RFC 8446 TLS 1.3 handshake + AEAD record framing over `FiberStream`; suspends fibers cleanly on `EAGAIN`; X25519 / ML-KEM-1024 / hybrid, Ed25519 / ML-DSA-87, SNI, ALPN (`"h2"`, `"http/1.1"`), X.509 chain & hostname verification, SHA-256 SPKI pinning, graceful `close_notify` & drop-time key zeroization. |
| `net_async.h2` | `H2Client`, `H2Server`, `H2Config`, `HpackEncoder`, `HpackDecoder`, `h2_serve_connection` | RFC 9113 HTTP/2 framing (`DATA`, `HEADERS`, `PRIORITY`, `RST_STREAM`, `SETTINGS`, `PING`, `GOAWAY`, `WINDOW_UPDATE`, `CONTINUATION`), full 256-symbol RFC 7541 HPACK static + dynamic table + Huffman codec, connection & per-stream flow control, concurrent multiplexed streams over one connection, and anti-DoS hardening (HPACK bomb, CONTINUATION flood, rapid `RST_STREAM` cap, invalid stream ID rejection). |
| `net_async.client` | `AsyncHttpClient`, `AsyncHttpClientConfig`, `AsyncHttpRequest`, `AsyncHttpResponse`, `PoolStats` | Per-origin bounded keep-alive HTTP/1.1 & multiplexed HTTP/2 pool, automatic stale/dead socket eviction, streaming chunked/Content-Length reads with strict `max_response_bytes` cap, bounded exponential-backoff retries with jitter (idempotent methods only by default), `CancelToken` / `DeadlineScope` propagation, `std.safe.SafeUrl` SSRF & CRLF guards, and mandatory cross-origin `Authorization` / `Proxy-Authorization` / `Cookie` stripping on redirects. |
| `net_async.dns` | `AsyncDnsResolver`, `AsyncDnsConfig`, `DnsServer`, `DnsStats` | Non-blocking RFC 1035 UDP `A` & `AAAA` resolver via `Fiber.readable(fd)`, cryptographic 16-bit TXID + question + peer verification (anti-spoofing), strict compression-pointer loop rejection, CNAME chain resolution, bounded retries/timeouts, and bounded TTL cache. |
| `net_async.rpc` | `RpcClient`, `RpcServer`, `RpcConfig`, `RpcStatus`, `RpcError`, `rpc_call_typed`, `rpc_call_h2_typed`, `rpc_dispatch_h2` | Length-prefixed multiplexed binary RPC framing over TCP, `FiberTlsStream`, and HTTP/2 streams compatible with `sproto`-generated Protobuf v3 codecs, with per-call deadlines, wire `CANCEL` propagation, pre-allocation `max_frame_size` enforcement, and canonical gRPC status codes. |

## Quick Example

```sweat
module app.main

@forbid(unsafe)

use fibers (Fiber, Runtime)
use net_async (
  AsyncHttpClient, AsyncHttpClientConfig, AsyncHttpRequest,
  H2Client, H2Config, H2Request, H2Response, H2Server
)

fn main() io {
  let rt = Runtime.with_workers(4usize) else panic("runtime")
  let _ = rt.block_on(fn(f: Fiber) async io -> Int {
    let client = AsyncHttpClient.default()
    let resp = client.get(ref f, "https://example.com/") else { return 1 }
    client.close(ref f)
    resp.status
  })
}
```

## Verification

```bash
./build/sweat-stage2 check packages/net-async
./build/sweat-stage2 lint packages/net-async
./build/sweat-stage2 safety-audit packages/net-async --strict
./build/sweat-stage2 test packages/net-async --check-leaks --report-allocs
python3 tests/test_net_async.py --compiler ./build/sweat-stage2
```
