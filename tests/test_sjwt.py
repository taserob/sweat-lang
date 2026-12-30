"""sjwt tests. Run from the repository root after building build/sjwt."""
import base64
import hashlib
import hmac
import json
import subprocess
import tempfile
from pathlib import Path

BIN = "build/sjwt"
SECRET = "s3cr3t"

# --- Independent pure-Python Ed25519 (RFC 8032 algorithm, hashlib only) ---

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493


def _inv(x):
    return pow(x, _Q - 2, _Q)


_D = (-121665 * _inv(121666)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x & 1:
        x = _Q - x
    return x


_BY = 4 * _inv(5) % _Q
_B = (_xrecover(_BY) % _Q, _BY)


def _add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    return ((x1 * y2 + y1 * x2) * _inv(1 + _D * x1 * x2 * y1 * y2) % _Q,
            (x1 * x2 + y1 * y2) * _inv(1 - _D * x1 * x2 * y1 * y2) % _Q)


def _mul(P, e):
    if e == 0:
        return (0, 1)
    Q = _mul(P, e // 2)
    Q = _add(Q, Q)
    return _add(Q, P) if e & 1 else Q


def _encpoint(P):
    x, y = P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decpoint(s):
    bits = int.from_bytes(s, "little")
    x = _xrecover(bits & ((1 << 255) - 1))
    if (x & 1) != (bits >> 255):
        x = _Q - x
    return (x, bits & ((1 << 255) - 1))


def _hint(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def ed_sign(msg, seed):
    h = hashlib.sha512(seed).digest()
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    pub = _encpoint(_mul(_B, a))
    r = _hint(h[32:] + msg) % _L
    renc = _encpoint(_mul(_B, r))
    s = (r + _hint(renc + pub + msg) * a) % _L
    return renc + s.to_bytes(32, "little"), pub


def ed_verify(sig, msg, pk):
    if len(sig) != 64 or len(pk) != 32:
        return False
    r_pt = _decpoint(sig[:32])
    a_pt = _decpoint(pk)
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    return _mul(_B, s) == _add(r_pt, _mul(a_pt, _hint(sig[:32] + pk + msg) % _L))


# RFC 8032 TEST 1 seed/public key (used as a fixed cross-check keypair).
RFC_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC_PK = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(seg):
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def hs256_token(header, payload, secret=SECRET):
    msg = (b64u(json.dumps(header, separators=(",", ":")).encode()) + "."
           + b64u(json.dumps(payload, separators=(",", ":")).encode())).encode()
    return msg.decode() + "." + b64u(hmac.new(secret.encode(), msg, hashlib.sha256).digest())


def ed_token(header, payload, seed=RFC_SEED):
    msg = (b64u(json.dumps(header, separators=(",", ":")).encode()) + "."
           + b64u(json.dumps(payload, separators=(",", ":")).encode())).encode()
    sig, _ = ed_sign(msg, seed)
    return msg.decode() + "." + b64u(sig)


def run(args, data=b""):
    return subprocess.run([BIN, *args], input=data, capture_output=True, timeout=30)


def check(args, data, rc=0):
    result = run(args, data)
    assert result.returncode == rc, (args, result.returncode, result.stderr)
    if rc == 0:
        assert not result.stderr, (args, result.stderr)
    return result


def reject(args, data, rc, needle):
    result = run(args, data)
    assert result.returncode == rc, (args, result.returncode, result.stdout, result.stderr)
    assert needle in result.stderr, (args, result.stderr)


def decode_json_pretty(out):
    dec = json.JSONDecoder()
    text = out.decode()
    hdoc, n1 = dec.raw_decode(text)
    pdoc, _ = dec.raw_decode(text[n1:].lstrip())
    return hdoc, pdoc


def tests(tmp):
    for flag in ("--help", "--version"):
        assert b"sjwt" in subprocess.check_output([BIN, flag])
    assert subprocess.check_output([BIN, "--version"]).strip() == b"sjwt 0.1.0"
    reject([], b"", 2, b"subcommand")
    reject(["bogus"], b"", 2, b"unknown subcommand")

    # Python Ed25519 implementation anchor: derived public key for the RFC seed.
    _, derived_pk = ed_sign(b"", RFC_SEED)
    assert derived_pk == RFC_PK

    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": "alice", "exp": 2000000000}
    token = hs256_token(header, payload)

    # decode: pretty (default), --json, --compact; stdin token.
    hdoc, pdoc = decode_json_pretty(check(["decode", token], b"").stdout)
    assert hdoc == header and pdoc == payload
    got = json.loads(check(["decode", "--json", token], b"").stdout)
    assert got == {"header": header, "payload": payload, "signature_bytes": 32}, got
    got = json.loads(check(["decode", "--compact", token], b"").stdout)
    assert got == {"header": header, "payload": payload, "signature_bytes": 32}, got
    hdoc, pdoc = decode_json_pretty(check(["decode", "-"], token.encode() + b"\n").stdout)
    assert pdoc == payload
    # decode never verifies: a bogus signature still decodes.
    bad_sig = token.rsplit(".", 1)[0] + "." + b64u(b"\x00" * 32)
    got = json.loads(check(["decode", "--json", bad_sig], b"").stdout)
    assert got["signature_bytes"] == 32 and got["payload"] == payload

    # Malformed tokens: exit 1.
    for bad in ("onlyone", "a.b", "a.b.c.d", ".e30.e30", "e30..e30",
                "!!!.e30.e30", token + "=", "e31.e30.e30"):
        reject(["decode", bad], b"", 1, b"malformed")
    reject(["decode", b64u(b'{"alg":"HS256"}') + "." + b64u(b"not json") + "." + b64u(b"x")],
           b"", 1, b"invalid JSON")

    # HS256 sign/verify round-trip, cross-checked with Python hmac.
    signed = check(["sign", "--alg", "HS256", "--secret", SECRET,
                    "--payload", '{"sub":"alice","exp":2000000000}'], b"").stdout.decode().strip()
    hseg, pseg, sseg = signed.split(".")
    expected = hmac.new(SECRET.encode(), (hseg + "." + pseg).encode(), hashlib.sha256).digest()
    assert hmac.compare_digest(unb64u(sseg), expected)
    result = check(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1700000000", signed], b"")
    assert json.loads(result.stdout) == {"sub": "alice", "exp": 2000000000}
    # Python-signed token verifies in sjwt; stdin token form works too.
    check(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1700000000", token], b"")
    check(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1700000000", "-"],
          token.encode() + b"\n")
    # Secret file (trailing newline stripped).
    secret_path = tmp / "secret.txt"
    secret_path.write_text(SECRET + "\n")
    check(["verify", "--alg", "HS256", "--secret-file", str(secret_path),
           "--now", "1700000000", token], b"")

    # Default keygen produces CNSA 2.0 MLDSA87 keys.
    pq_keys = json.loads(check(["keygen"], b"").stdout)
    assert pq_keys["alg"] == "MLDSA87"
    assert len(pq_keys["private_hex"]) == 4896 * 2 and len(pq_keys["public_hex"]) == 2592 * 2

    # EdDSA: keygen -> sign -> verify, cross-checked with pure-Python Ed25519.
    keys1 = json.loads(check(["keygen", "--alg", "EdDSA"], b"").stdout)
    keys2 = json.loads(check(["keygen", "--alg", "EdDSA"], b"").stdout)
    assert len(keys1["private_hex"]) == 64 and len(keys1["public_hex"]) == 64
    assert keys1["private_hex"] != keys2["private_hex"]
    etoken = check(["sign", "--alg", "EdDSA", "--key-hex", keys1["private_hex"],
                    "--payload", '{"sub":"bob"}'], b"").stdout.decode().strip()
    hseg, pseg, sseg = etoken.split(".")
    assert ed_verify(unb64u(sseg), (hseg + "." + pseg).encode(), bytes.fromhex(keys1["public_hex"]))
    check(["verify", "--alg", "EdDSA", "--pubkey-hex", keys1["public_hex"], etoken], b"")
    reject(["verify", "--alg", "EdDSA", "--pubkey-hex", keys2["public_hex"], etoken], b"",
           1, b"signature mismatch")
    # Python-signed EdDSA token (RFC seed) verifies in sjwt.
    pytoken = ed_token({"alg": "EdDSA", "typ": "JWT"}, {"sub": "carol"})
    check(["verify", "--alg", "EdDSA", "--pubkey-hex", RFC_PK.hex(), pytoken], b"")
    # Public key via file (hex + newline).
    pub_path = tmp / "pub.hex"
    pub_path.write_text(keys1["public_hex"] + "\n")
    check(["verify", "--alg", "EdDSA", "--pubkey-file", str(pub_path), etoken], b"")

    # alg=none refusal (all casings) and --alg validation.
    for none_alg in ("none", "None", "NONE"):
        t = hs256_token({"alg": none_alg}, {"sub": "mallory"}) .rsplit(".", 1)[0] + "."
        reject(["verify", "--alg", "HS256", "--secret", SECRET, t], b"", 1, b"alg=none")
    reject(["verify", "--alg", "none", "--secret", SECRET, token], b"", 2, b"--alg")

    # Algorithm confusion: exact alg match is required.
    reject(["verify", "--alg", "EdDSA", "--pubkey-hex", RFC_PK.hex(), token], b"", 1, b"mismatch")
    reject(["verify", "--alg", "HS256", "--secret", SECRET, etoken], b"", 1, b"mismatch")

    # Tampering: payload, header, and signature.
    tampered_payload = hseg + "." + b64u(b'{"sub":"mallory"}') + "." + sseg  # HS256 parts reassigned below
    good = hs256_token(header, payload).split(".")
    tampered_payload = good[0] + "." + b64u(b'{"sub":"mallory","exp":2000000000}') + "." + good[2]
    reject(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1700000000", tampered_payload],
           b"", 1, b"signature mismatch")
    tampered_header = b64u(b'{"alg":"HS256","typ":"JWT","kid":"x"}') + "." + good[1] + "." + good[2]
    reject(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1700000000", tampered_header],
           b"", 1, b"signature mismatch")
    sig_bytes = bytearray(unb64u(good[2]))
    sig_bytes[0] ^= 1
    tampered_sig = good[0] + "." + good[1] + "." + b64u(bytes(sig_bytes))
    reject(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1700000000", tampered_sig],
           b"", 1, b"signature mismatch")
    reject(["verify", "--alg", "HS256", "--secret", "wrong", "--now", "1700000000", token],
           b"", 1, b"signature mismatch")

    # exp / nbf / leeway (exp=1000 boundary semantics).
    exp_token = hs256_token(header, {"sub": "a", "exp": 1000})
    check(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "999", exp_token], b"")
    reject(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1000", exp_token],
           b"", 1, b"expired")
    check(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1005",
           "--leeway", "10", exp_token], b"")
    reject(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1010",
            "--leeway", "10", exp_token], b"", 1, b"expired")
    nbf_token = hs256_token(header, {"nbf": 2000})
    reject(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1999", nbf_token],
           b"", 1, b"not yet valid")
    check(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1990",
           "--leeway", "10", nbf_token], b"")
    check(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "9999999999",
           hs256_token(header, {"sub": "a"})], b"")

    # iss / aud / sub checks (aud as string and as list).
    claims_token = hs256_token(header, {"iss": "issuer1", "aud": "api", "sub": "alice", "exp": 2000000000})
    base = ["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1700000000"]
    check(base + ["--iss", "issuer1", "--aud", "api", "--sub", "alice", claims_token], b"")
    reject(base + ["--iss", "evil", claims_token], b"", 1, b"iss claim mismatch")
    reject(base + ["--aud", "web", claims_token], b"", 1, b"aud claim mismatch")
    reject(base + ["--sub", "mallory", claims_token], b"", 1, b"sub claim mismatch")
    aud_list = hs256_token(header, {"aud": ["api", "web"]})
    check(base + ["--aud", "web", aud_list], b"")

    # sign options: claims typing, kid, exp/iat override.
    signed = check(["sign", "--alg", "HS256", "--secret", SECRET, "--kid", "k1",
                    "--claim", "sub=alice", "--claim", "admin=true",
                    "--claim", "score=42", "--claim", "note=hi there",
                    "--exp", "2000000000", "--iat", "1700000000"], b"").stdout.decode().strip()
    got = json.loads(check(["decode", "--json", signed], b"").stdout)
    assert got["header"] == {"alg": "HS256", "typ": "JWT", "kid": "k1"}, got
    assert got["payload"] == {"sub": "alice", "admin": True, "score": 42,
                              "note": "hi there", "exp": 2000000000, "iat": 1700000000}, got
    check(["verify", "--alg", "HS256", "--secret", SECRET, "--now", "1700000000", signed], b"")
    reject(["sign", "--alg", "HS256", "--secret", SECRET, "--payload", "notjson"], b"", 1, b"payload")
    reject(["sign", "--alg", "HS256", "--secret", SECRET, "--payload", "[1,2]"], b"", 1, b"object")
    reject(["sign", "--alg", "HS256", "--secret", SECRET], b"", 2, b"--payload")

    # Usage errors.
    reject(["verify", "--alg", "HS256", token], b"", 2, b"--secret")
    reject(["verify", "--alg", "HS256", "--pubkey-hex", RFC_PK.hex(), token], b"", 2, b"EdDSA")
    reject(["verify", token], b"", 2, b"--alg")
    reject(["sign", "--alg", "HS256", "--secret", SECRET, "--claim", "noequals"], b"", 1, b"--claim")
    reject(["decode", "--bogus", token], b"", 2, b"unknown option")
    reject(["verify", "--alg", "EdDSA", "--pubkey-hex", "abcd", token], b"", 1, b"alg")
    reject(["keygen", "extra"], b"", 2, b"keygen")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        tests(Path(directory))
        print("sjwt tests passed")
