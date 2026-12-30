# `mcp` — Model Context Protocol Client & Server SDK for Sweat

100% `@forbid(unsafe)`, `@deny(unused_must_use)`, zero-libc Model Context Protocol (MCP) client and server SDK for Sweat applications.

## Features

- **JSON-RPC 2.0 Core (`mcp.jsonrpc`)** — Requests, responses, notifications, batch framing (`RpcFrame`), standard JSON-RPC 2.0 and MCP error codes (`-32700`, `-32600`, `-32601`, `-32602`, `-32603`, `-32002`, `-32003`, `-32004`), strict duplicate-key-rejecting parsing via `std.json.parse_unique_bounded`, and `IdCorrelator` preventing mismatched or duplicate response IDs.
- **MCP Lifecycle & Protocol (`mcp.protocol`, `mcp.server`, `mcp.client`)** — Protocol version & capability negotiation (`initialize`, `notifications/initialized`, `ping`), typed tools (`ToolDef`, `ToolProperty`, JSON Schema builder, `tools/list`, `tools/call`, structured content & `isError`), resources (`resources/list`, `resources/read`), prompts (`prompts/list`, `prompts/get` with required argument validation), and structured progress & task status envelopes (`notifications/progress`, `tasks/list`, `tasks/get`, `tasks/cancel`).
- **Transports (`mcp.transport`)**:
  - `StdioTransport` — Newline-delimited JSON framing (`encode_line`, `decode_line`, `read_message`, `write_message`, `serve_stdio`).
  - `StreamableHttpServer` / `StreamableHttpClient` — HTTP `POST`/`DELETE`, Server-Sent Events (`text/event-stream` with `SseEvent` & `parse_sse_stream`), CSPRNG `Mcp-Session-Id` minting & constant-time validation, `Origin` checking, live `std.http` support, and deterministic in-memory HTTP+SSE loopback (`connect_http_loopback`).
  - `TestTransport` — Deterministic in-memory client <-> server loopback with full wire transcript logging and fault injection.
- **OAuth 2.1 Bearer & PKCE S256 (`mcp.oauth`)** — RFC 7636 PKCE S256 (`pkce_generate`, `pkce_challenge_s256`, constant-time `pkce_verify_s256`), RFC 6750 Bearer token extraction, SHA-256 constant-time token matching (`std.pqc.ct_eq_str`), audience/expiry/scope checks, and `WWW-Authenticate` challenge generation.

## Verification

```bash
./build/sweat-stage2 check packages/mcp --forbid-unsafe --no-cache
./build/sweat-stage2 lint packages/mcp --no-cache
./build/sweat-stage2 safety-audit packages/mcp --strict
./build/sweat-stage2 test packages/mcp --check-leaks --no-cache
```
