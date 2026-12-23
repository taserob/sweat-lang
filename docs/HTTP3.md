# Choosing HTTP/3 header compression

`std.quic` provides an experimental HTTP/3 client and server. The existing
`connect_ipv4`, `connect_ipv6`, `accept` and `from_quic` calls use the
99-entry QPACK static table and literal values. Choose `QpackMode.dynamic`
when establishing a connection to allow repeated headers to use a
connection-local table. `QpackMode.fixed` selects the static policy
explicitly. Change modes by opening a new connection: HTTP/3 sends
SETTINGS once per connection.

```sweat
module web
use std.quic (Http3Client, Http3Connection, Http3Server, QpackMode, QuicError)
use std.tls (TlsConfig)

fn connect(port: U32, cfg: TlsConfig, compress: Bool) io fails QuicError -> Http3Connection {
  let mode = if compress { QpackMode.dynamic } else { QpackMode.fixed }
  Http3Client.connect_ipv4_with_qpack(127u8, 0u8, 0u8, 1u8, port, cfg, mode, 5000u32)?
}

fn accept(inout server: Http3Server) io fails QuicError -> Http3Connection {
  server.accept_with_qpack(QpackMode.dynamic, 5000u32)?
}
```

Configure TLS with the expected server name, trusted CA and `h3` ALPN.
IPv6 uses `Http3Client.connect_ipv6_with_qpack(address, port, cfg, mode,
timeout_ms)`. For a new QUIC connection use
`Http3Connection.from_quic_with_qpack(conn, mode, timeout_ms)`.
The 0-RTT convenience methods keep static compression. Table contents
never carry over to a new connection.

## Limits and privacy

- Static mode advertises zero table capacity. Dynamic mode advertises
  4,096 bytes and zero blocked streams. It needs credit for three
  unidirectional streams: control, encoder and decoder. A peer advertising
  zero capacity receives static field sections. A sender waits for
  confirmation of insertion before referencing a value, so the receiver
  never has to wait for an insertion to decode a field section.
- Sweat considers one printable ASCII value of 8–512 bytes per name for
  `accept`, `accept-language`, `cache-control`, `content-type`, `server`
  and `user-agent`. Exact static matches use the static table. Other or
  changed values stay literal. This conservative sender keeps its first
  entries until connection close.
- Authorization, proxy authorization, cookie, set-cookie, `x-api-key`,
  `x-auth-token` and `x-access-token` use the never-index bit. Keep
  these names out of peer tables too: Sweat rejects incoming insertions
  for them, including mixed-case spellings. Keep
  secrets out of the six eligible fields. Use separate connections for
  different trust domains. Compression can expose length information.
- A raw `QuicStreamConnection` allows eight locally initiated
  bidirectional streams per connection, with no replenishment. HTTP/3
  connections opt in (see below) to recycled stream slots and raised
  flow-control windows instead. The QPACK Huffman reader supports
  printable ASCII. For background see
  [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204) and
  [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114).

## Pipelining and stream replenishment

`Http3Connection.from_quic_with_qpack` enables replenishment on the QUIC
connection: the endpoint advertises `MAX_STREAMS` 128 and `MAX_DATA`
4 MiB (per-stream window 256 KiB, replacing the raw 4 KiB / 8 KiB
defaults), recycles its fixed 128-slot stream table only after a stream
finished in both directions, and raises `MAX_STREAMS` by 32 for every 32
completed peer streams (`MAX_DATA` rides the credit sent after each
read). One HTTP/3 connection can therefore carry an unbounded number of
sequential requests in bounded memory. The raw transport defaults are
unchanged: without HTTP/3, the ninth bidirectional stream still fails
with code 4.

Queue requests without waiting for responses, then transmit everything
in one flush:

```sweat
module webpipe
use std.quic (Http3Connection, Http3Header, QuicError)

fn pipe(inout c: Http3Connection, inout s: Http3Connection) io fails QuicError -> Unit {
  var headers: List[Http3Header] = List.empty()
  var resp_headers: List[Http3Header] = List.empty()
  let body = Bytes.empty()
  let sid = c.send_request_async("GET", "localhost", "/42", headers, body)?
  s.queue_response(sid, 200, resp_headers, body)?
  c.flush(5000u32)?
  s.flush(5000u32)?
  let _ = c.poll_responses(64usize, 5000u32)?
  let _ = s.poll_requests(64usize, 5000u32)?
}
```

`send_request_async` / `queue_response` only queue bytes (QPACK encoding
and decoder feedback happen at queue time, in order); `flush` transmits
the whole queue. At the QUIC layer, `queue_stream` + `flush_tx` provide
the same batching and `drain_rx` processes already-received datagrams
without waiting. Stream credit is enforced when queueing: if the peer's
advertised `MAX_STREAMS` is exhausted, `send_request_async` fails with
code 4 — flush and poll (which process the peer's replenishment frames),
then retry. A queue-ahead window up to the advertised 128 streams works
without interleaved retries. `poll_*` returns as soon as the requested
count is complete, or with what arrived when the timeout expires
(failing with code 110 only when nothing arrived).

Three transport details keep pipelined load from stalling on loss:

- `flush_tx` *coalesces* queued STREAM frames from many streams (plus
  any pending QPACK instructions, ACKs and credit frames) into single
  ~1,180-byte packets, so dozens of small requests ride one packet and
  one AEAD encryption. Retransmission replays the exact coalesced
  payload with a fresh packet number.
- In replenished mode ACKs and MAX_DATA / MAX_STREAM_DATA /
  MAX_STREAMS credit are *deferred*: consumed ranges and credit raises
  are piggybacked on the next transmission (or one bare control packet
  at the end of a drain) instead of a packet per read. Raw connections
  keep immediate ACKs and per-read credit.
- Every blocking path services the retransmit timer (`pump` retransmits
  the oldest unacknowledged packet when its probe timer expires, with
  backoff capped at 1 s), because a pipelined `flush` returns with
  packets still in flight; a peer that then blocks in a read keeps
  recovering them instead of idling forever after a single loss.

Slot recycling is generation-based: a recycled slot's previous occupant
is complete only after both FINs *and* full delivery, and a stream we
opened and transmitted on counts as busy even before any response
arrives, so the peer's next generation can never collide with an
incomplete occupant. Header sections referencing QPACK inserts still
in flight are deferred at the HTTP/3 layer (entry stays buffered and
is retried once encoder-stream instructions land) rather than closing
the connection; the receiver itself still rejects blocked sections.

When more than 128 QPACK sections await decoder acknowledgment, the
sender emits that section with the static table instead of blocking or
failing; queued insertions still ship and are referenced by later
sections once acknowledgments drain. The never-indexed
authorization/cookie rules above are unchanged. Run
`python3 tests/test_http3_pipeline.py` (600+ pipelined requests on one
connection, fixed and dynamic) and
`python3 tests/bench_http3_throughput.py` (loopback multi-connection
pipelined throughput, static vs dynamic).

## Measuring the cost

Read `connection.qpack_stats()` on both peers. `header_bytes` counts
outbound field sections. `instruction_bytes` includes the outbound QPACK
stream type prefixes, insertions and feedback actually sent. Feedback
is flushed before the next outbound message. Add these counters across
both endpoints to account for the cost of setting up and using the tables.
They exclude HTTP/3 frame headers, SETTINGS, QUIC, TLS, UDP and IP overhead.
`references` counts dynamic field references. `encoder_bytes` and
`decoder_bytes` report current RFC table sizes, including 32 bytes per
entry, independently of the allocator.

Run `python3 tests/test_http3_qpack.py --compiler build/sweat-stage2` to
exercise all four client/server combinations. For a separate estimate of
resident memory, `python3 tests/test_qpack_sender.py --measure` samples
private pages in five Linux processes per mode, each retaining 8,192
encoder/decoder pairs. The estimate includes process overhead amortized
over those pairs and excludes sockets, TLS and QUIC buffers. With the
optional Python `pylsqpack` module installed, add `--interop` to verify
the emitted instructions and field sections with an independent decoder.

## Loopback measurements

With the 1.1.7 development compiler on Linux x86-64, dynamic QPACK
saved **38.9%** for repeated headers and cost **1.0% more** for changing
headers without packet loss. Static mode remains the default. It also
had lower median latency in every pair. Sweat currently waits for
transport acknowledgements when writing instructions.

Each row covers 30 fresh connections, eight sequential requests each.
The byte columns sum both directions. Times are request latency in
milliseconds, excluding connection establishment and shutdown. Each
endpoint checked the headers and echoed body. All 1,920 requests
completed with no mismatches or timeouts.

| Headers | Mode | Dropped / eligible packets | Field bytes | Instruction bytes | p50 | p95 | p99 |
|---|---|---:|---:|---:|---:|---:|---:|
| Repeated | Static | No loss | 258,000 | 0 | 0.350 | 0.802 | 1.187 |
| Repeated | Dynamic | No loss | 135,030 | 22,710 | 0.757 | 1.681 | 2.316 |
| Changing | Static | No loss | 186,300 | 0 | 0.361 | 0.904 | 1.371 |
| Changing | Dynamic | No loss | 172,230 | 15,960 | 0.508 | 1.140 | 1.752 |
| Repeated | Static | 131 / 2,456 | 258,000 | 0 | 0.449 | 28.512 | 1,000.692 |
| Repeated | Dynamic | 213 / 4,341 | 139,552 | 22,696 | 1.024 | 81.425 | 110.855 |
| Changing | Static | 110 / 2,414 | 186,300 | 0 | 0.427 | 28.156 | 81.516 |
| Changing | Dynamic | 167 / 3,638 | 172,498 | 15,957 | 0.636 | 28.512 | 190.361 |

The proxy targeted 5% loss on short-header packets in both directions,
including shutdown, and forwarded a packet after two consecutive drops.
Both modes started with the same random draws. Packet counts and loss
positions differed. At 240 samples per row a few retransmissions can
move p99 substantially. These runs do not establish a tail-latency win.
In the changing workload, `server` still repeats. Both workloads send
synthetic credentials and cookies.

A repeat with the same seed completed another 1,920 requests without
mismatches or timeouts. Without loss the byte totals were unchanged.
With loss, dynamic compression saved 37.2% for repeated headers and
cost 1.2% more for changing headers, including instructions. Static
mode again had lower median latency in all four comparisons. For changing
headers under loss the p99 ordering reversed: 1,001.534 ms static and
190.344 ms dynamic. For repeated headers under loss, p95 was 29.547 ms
static and 82.780 ms dynamic, while p99 was 1,002.630 ms and 191.363 ms.

The separate codec test measured **245 bytes** per static pair and
**1,077 bytes** per dynamic pair with two entries in each direction.
With one live connection per process after eight exchanges, the median
paired change in private pages over 15 pairs was **0 KiB client, +4 KiB
server** for each workload. In a repeat with 15 more pairs, the client
change for changing headers was +4 KiB; the other three medians held.
That measurement includes runtime, TLS and
transport state and has page-level resolution. The configured 4,096-byte
table capacity is an accounting limit, not a process memory limit.

```sh
python3 tests/bench_http3.py --compiler build/sweat-stage2 \
  --connections 30 --requests-per-connection 8 --loss-rates 0,0.05 \
  --seed 20260701 --out build/http3.json
python3 tests/bench_http3_memory.py --compiler build/sweat-stage2 \
  --pairs 15 --out build/http3-memory.json
```
