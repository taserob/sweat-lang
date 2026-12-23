# sjwt

An offline JWT/JWS inspector, verifier, and signer in Sweat, using only
the standard library (`std.pqc` for HMAC-SHA256 and Ed25519,
`std.json` for parsing, `std.time` for the wall clock). No network
access is ever used.

```sh
./build/sweat-stage2 build apps/sjwt --release --strip --no-cache --human -o build/sjwt
build/sjwt keygen
build/sjwt sign --alg HS256 --secret s3cr3t --claim sub=alice --exp 2000000000
build/sjwt decode "$TOKEN"
build/sjwt verify --alg HS256 --secret s3cr3t --now 1700000000 "$TOKEN"
python3 tests/test_sjwt.py
```

## Commands

- `sjwt decode [--json|--compact] [TOKEN|-]` — decode a 3-part
  base64url JWT and print the header and payload (pretty JSON by
  default, or one structured
  `{"header":…,"payload":…,"signature_bytes":N}` object with `--json`
  (pretty) / `--compact`). Malformed structure, non-canonical
  base64url (padding, invalid characters, non-zero trailing bits), or
  invalid/duplicate-key JSON is rejected. **Decoding never verifies
  the signature** and never claims to.
- `sjwt verify --alg HS256|EdDSA (--secret S | --secret-file F | --pubkey-hex H | --pubkey-file F)
  [--now EPOCH] [--leeway SEC] [--iss S] [--aud S] [--sub S] [TOKEN|-]`
  — verify the signature and claims. On success the compact payload
  JSON is printed.
- `sjwt sign --alg HS256|EdDSA (--secret S | --secret-file F | --key-hex H | --key-file F)
  (--payload JSON | --claim K=V …) [--kid S] [--exp EPOCH] [--iat EPOCH]`
  — print a signed JWT. `--payload` must be a JSON object; `--claim`
  pairs are merged over it in order (later wins). Claim values that
  parse as JSON (`42`, `true`, `null`, `"str"`, arrays/objects) keep
  that type; anything else is a string. `--exp`/`--iat` set those
  claims (overriding payload values).
- `sjwt keygen` — print a fresh Ed25519 keypair as
  `{"private_hex":"…","public_hex":"…"}` from the OS CSPRNG. The
  private key is the 32-byte seed accepted by `sign --key-hex`.
- `--help`, `--version` (`sjwt 0.1.0`) at the top level or after a
  subcommand.

Tokens come from the positional argument or from stdin (when omitted
or `-`), with surrounding whitespace trimmed.

## Security properties

- `alg=none` tokens are always refused when verifying (any casing),
  and `--alg` must match the token header's `alg` exactly — this
  defeats algorithm-confusion attacks (e.g. verifying an HS256 token
  as EdDSA or vice versa). `--alg none` is rejected as a usage error.
- HS256 verification recomputes HMAC-SHA256 over the exact ASCII
  `header.payload` bytes and compares with `std.pqc`'s constant-time
  `ct_eq`. EdDSA verification uses real Ed25519 verification with a
  32-byte public key (hex via `--pubkey-hex` or a hex file).
- Claims: `exp` is enforced when present (expired iff
  `now - leeway >= exp`), `nbf` when present (not yet valid iff
  `now + leeway < nbf`), and `--iss`/`--aud`/`--sub` must match exactly
  (`aud` may be a string or a list containing the expected value).
  `--now` overrides the wall clock for deterministic testing.
- Secret files are read verbatim except for one optional trailing
  newline; key files contain hex text (surrounding whitespace ignored).
  Malformed key material (bad hex, wrong length) is an error.

## Exit status

- `0` — success (for `verify`: signature and all claim checks passed).
- `1` — decode/verification failure, malformed token or key material,
  or I/O error.
- `2` — usage error (unknown/missing/conflicting options).
