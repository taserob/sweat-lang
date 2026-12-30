# Explicit `effect Tls`, `effect Crypto`, `effect PqcCrypto` & Static AWS-LC DI

Sweat treats cryptography and TLS as **first-class algebraic effects** (`pub effect Crypto`, `pub effect PqcCrypto`, `pub effect Tls`) with **Post-Quantum (CNSA 2.0) first** defaults and **zero-C pure-Sweat** binaries out of the box.

When compliance, FIPS 140-3, or hardware-accelerated C engines are required, programs can inject **AWS-LC** (statically linked with `sweat_awslc_*` symbol prefixing or dynamically loaded) or **OpenSSL 3.x / 4.x** inside any lexical scope or fiber — without rewriting business logic, without breaking pure-Sweat defaults, and without sacrificing post-quantum security.

---

## 1. Zero-C Default vs Scoped Provider DI

| Provider Handler | Engine | C Deps | Targets | PQC Key Exchange | PQC Signatures |
|---|---|---|---|---|---|
| `with_native_tls` *(default)* | Pure-Sweat RFC 8446 TLS 1.3 Memory-BIO | **None** (`0 PT_INTERP`) | Linux, macOS, Windows, Wasm32, bare-metal | `X25519MLKEM1024`, `MLKEM1024` | `ML-DSA-87`, `Ed25519`, RSA-PSS, ECDSA |
| `with_awslc_tls` / `try_with_awslc_tls` | AWS-LC Memory-BIO (`--features awslc-static` or `--features awslc`/`awslc-tls`) | Static `libsweat_awslc_{ssl,crypto}.a` (**0 `libssl.so`/`libcrypto.so` `DT_NEEDED`**) or dynamic | Linux, macOS, Windows, Android, iOS | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024` | AWS-LC + Sweat FIPS 204 fallback |
| `with_openssl_tls` / `try_with_openssl_tls` | OpenSSL 3.x / 4.x Memory-BIO (`--features openssl-tls`) | Dynamic `libssl`/`libcrypto` | Linux, macOS | `X25519MLKEM768`, `MLKEM1024` (OpenSSL 3.5+/4.x) | OpenSSL + Sweat FIPS 204 fallback |
| `with_fail_closed_tls` | Deny-all capability guard | **None** | All targets | Denied (fail-closed) | Denied (fail-closed) |

### Unified TLS + Crypto + PQC Routing
- **`with_native_tls_and_crypto`** / **`with_awslc_tls_and_crypto`** / **`with_openssl_tls_and_crypto`** install both `effect Tls` and `effect Crypto` (plus scoped ambient overrides for `std.tls`, `std.http`, `std.pqc`, and `packages/net-async`) in a single zero-stack tail-resumptive handler.
- **`pub effect PqcCrypto`** (`std.pqc`) exposes CNSA 2.0 primitives (`ML-KEM-1024`, `ML-DSA-87`, `Hybrid X25519+ML-KEM-1024`, `Hybrid Ed25519+ML-DSA-87`, `SHA3-256/512`, `BLAKE3-256`) under `with_native_pqc_crypto`, `with_awslc_pqc_crypto`, and `with_openssl_pqc_crypto` — with AWS-LC/OpenSSL automatically falling back to Sweat's pure-Sweat FIPS 203/204 implementations whenever an older `libcrypto` does not export a PQC primitive.
- **Fiber-Safe Isolation**: Scoped provider stacks are keyed by the active execution owner (`Task*` on multi-worker fibers, OS `tid` on threads), so concurrent fibers on the same worker thread can safely run different TLS/Crypto providers without racing or leaking state across tasks.

---

## 2. Post-Quantum First Everywhere (`PqcPolicy`)

1. **Key Exchange Preference**:
   - Native default (`TlsConfig.{new,insecure,with_ca_pem,with_ca_der}` and `packages/net-async` `AsyncHttpClient`) enables `enable_hybrid_mlkem1024: true` (`X25519MLKEM1024` -> `MLKEM1024` -> `X25519` fallback under `PreferPqc`).
   - AWS-LC / OpenSSL configure `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM1024:X25519:P-256` with graceful fallback on older libraries.
   - Sweat's Pure-Sweat Memory-BIO server implements **RFC 8446 §4.1.4 HelloRetryRequest (HRR)**, allowing OpenSSL 3.5+/4.x and AWS-LC clients to negotiate full post-quantum `MLKEM1024` with pure-Sweat servers even under `RequirePqc`.
2. **Cipher Suites (256-Bit Grover-Safe First)**:
   - `TLS_AES_256_GCM_SHA384` (`0x1302`) > `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) > `TLS_AES_128_GCM_SHA256` (`0x1301`).
   - Under `PqcPolicy.RequirePqc`, `TLS_AES_128_GCM_SHA256` is omitted from ClientHello and rejected fail-closed if selected by any peer.
3. **Signature Algorithms**:
   - `TLS_SIG_MLDSA87` (`0x0906`) leads `TLS_SIG_ED25519` (`0x0807`) in both `std.tls` and `packages/net-async`.
   - `ClientIdentity.from_mldsa87_pem` / `from_mldsa87_secret_pem` / `from_secret_pem` support linear `SecretBytes` private-key zeroization on import and drop.
4. **Inspection Metadata**:
   - `TlsPeerInfo`, `TlsStream`, `AsyncStream`, and `FiberTlsStream` expose `is_post_quantum()`, `kex_group_name()`, `cipher_suite_name()`, and `tls_provider()`.

---

## 3. Transport-Agnostic Memory-BIO & `effect Tls`

Because `effect Tls` operates over pure byte buffers (`feed_ciphertext`, `drain_ciphertext`, `read_plaintext`, `write_plaintext`, `handshake_step`, `peer_info`, `export_keying_material`, `close_notify`), the exact same TLS engines work identically over:
- Synchronous `std.net.TcpStream` (`TlsStream` / `std.http`)
- Non-blocking `packages/net-async` fibers (`FiberTlsStream`, `FiberTlsListener`, `AsyncStream`, 100% `@forbid(unsafe)`)
- Deterministic in-memory transports (`tls_handshake_pair_memory` and `packages/simulation` `SimNet`)

```sweat
module tls_di_example

use std.pqc (SecretBytes)
use std.tls (
  Tls, TlsConfig, TlsError, TlsMemoryClientConfig, TlsMemoryServerConfig, TlsPeerInfo,
  tls_mem_open_client, tls_mem_open_server, tls_handshake_pair_memory,
  tls_mem_peer_info, tls_mem_close_session, with_native_tls
)

fn handshake_inner(ca_pem: String, srv_cert_pem: String, srv_key_pem: String) Tls io -> Result[TlsPeerInfo, TlsError] {
  let ccfg = TlsMemoryClientConfig.from_config(
    TlsConfig.with_ca_pem("localhost", ca_pem).with_alpn("h2").require_pqc()
  )
  let scfg = match TlsMemoryServerConfig.from_secret_pem(
    srv_cert_pem,
    SecretBytes.from_bytes(srv_key_pem.as_bytes())
  ) {
    .ok(s) { s.with_alpn("h2").require_pqc() }
    .err(e) { return Result.err(TlsError(code: e.code, message: e.message)) }
  }
  let ch = match tls_mem_open_client(ccfg) {
    .ok(h) { h }
    .err(e) { return Result.err(e) }
  }
  let sh = match tls_mem_open_server(scfg) {
    .ok(h) { h }
    .err(e) { tls_mem_close_session(ch); return Result.err(e) }
  }
  match tls_handshake_pair_memory(ch, sh) {
    .ok(_) {}
    .err(e) { tls_mem_close_session(ch); tls_mem_close_session(sh); return Result.err(e) }
  }
  let peer = tls_mem_peer_info(ch)
  tls_mem_close_session(ch)
  tls_mem_close_session(sh)
  peer
}

fn handshake_example(ca_pem: String, srv_cert_pem: String, srv_key_pem: String) io -> Result[TlsPeerInfo, TlsError] {
  with_native_tls(fn() { handshake_inner(ca_pem, srv_cert_pem, srv_key_pem) })
}
```

---

## 4. Static, Symbol-Prefixed, SHA-256-Pinned `native_archives`

To ship a single binary with **zero runtime `libssl.so`/`libcrypto.so`/`libssl.dylib` dependency**, build symbol-prefixed static AWS-LC archives with `tools/build_awslc_static.py` and pin their SHA-256 digests in `sweat.json` or `sweat.scfg`:

```bash
# Inspect reproducible build commands for any target:
python3 tools/build_awslc_static.py --list-targets
python3 tools/build_awslc_static.py --target x86_64-linux --dry-run

# Build and emit SHA-256 lock snippets:
python3 tools/build_awslc_static.py --target x86_64-linux --awslc-tag v1.51.0
```

### `sweat.json`
```json
{
  "name": "my-service",
  "version": "0.1.0",
  "native_archives": [
    {
      "name": "awslc_ssl",
      "target": "x86_64-linux",
      "path": "vendor/awslc/x86_64-linux/libsweat_awslc_ssl.a",
      "sha256": "<64-hex-sha256>",
      "symbol_prefix": "sweat_awslc_"
    },
    {
      "name": "awslc_crypto",
      "target": "x86_64-linux",
      "path": "vendor/awslc/x86_64-linux/libsweat_awslc_crypto.a",
      "sha256": "<64-hex-sha256>",
      "symbol_prefix": "sweat_awslc_"
    }
  ]
}
```

### `sweat.scfg`
```scfg
native_archives [
  {
    name "awslc_ssl"
    target "x86_64-linux"
    path "vendor/awslc/x86_64-linux/libsweat_awslc_ssl.a"
    sha256 "<64-hex-sha256>"
    symbol_prefix "sweat_awslc_"
  }
  {
    name "awslc_crypto"
    target "x86_64-linux"
    path "vendor/awslc/x86_64-linux/libsweat_awslc_crypto.a"
    sha256 "<64-hex-sha256>"
    symbol_prefix "sweat_awslc_"
  }
]
```

At build time, Sweat:
1. Rejects path traversal, symlinks, and missing or mismatched SHA-256 digests fail-closed (`E2354`) with TOCTOU-free file-descriptor verification.
2. Validates `symbol_prefix` (`[A-Za-z_][A-Za-z0-9_]{0,63}`).
3. Automatically enables `--features awslc-static,awslc` when `symbol_prefix == "sweat_awslc_"` and links the verified `.a` archives inside `-Wl,--start-group ... -Wl,--end-group`.
4. Produces an executable with **zero** `libssl.so` or `libcrypto.so` entries in `DT_NEEDED` (`readelf -d`).

---

## 5. Security Guarantees

- **Strict TLS 1.3 Only**: Both native and OpenSSL/AWS-LC engines pin `min_proto_version == TLS 1.3` and `max_proto_version == TLS 1.3` (TLS 1.2 / 1.1 / 1.0 peers are always rejected).
- **Fail-Closed Verification**: Empty trust stores fail closed unless `insecure_skip_verify: true` is explicitly opted in; hostname and IPv4/IPv6 SAN matching is strictly enforced (`X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`); SHA-256 SPKI pins are checked post-handshake even on C-engine sessions.
- **Linear Secret Zeroization**: Private-key PEM/DER inputs accept `SecretBytes` (linear type) and scrub memory immediately after import and on `Drop`.
- **Linux x86-64 `%fs` Base Isolation**: All C-ABI entry points (`crypto_c_abi_enter` / `crypto_c_abi_leave`) swap glibc's `%fs` base cleanly so Sweat fibers and C TLS libraries never corrupt each other's thread-local storage.
