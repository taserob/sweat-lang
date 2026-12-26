#!/usr/bin/env python3
"""Preconnected WebSocket transports and explicit TLS leaf-key trust."""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile

from test_crypto_tls import make_ca_and_leaf


def certificates(root):
    def openssl(*args, data=None):
        return subprocess.run(["openssl", *args], cwd=root, input=data, capture_output=True,
                              check=True, timeout=15).stdout

    def context(key, cert):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(root / cert, root / key)
        return ctx

    _, key, cert = make_ca_and_leaf(root, "ed25519", "trusted")
    trusted = context(key, cert)
    openssl("req", "-new", "-newkey", "ed25519", "-nodes", "-subj", "/CN=localhost",
            "-keyout", "relay.key", "-out", "relay.csr")
    spki = openssl("pkey", "-in", "relay.key", "-pubout", "-outform", "DER")
    pin = hashlib.sha256(spki).hexdigest()
    # Issue real self-signed certificates with the same key and different
    # validity periods. None matches the client's hostname or has a CA.
    (root / "ca.cnf").write_text("""[ca]
default_ca=local
[local]
database=index
new_certs_dir=.
serial=serial
default_md=default
policy=names
unique_subject=no
[names]
commonName=supplied
""")
    (root / "index").write_text("")
    (root / "serial").write_text("01\n")
    now = datetime.now(timezone.utc)

    def date(days):
        return (now + timedelta(days=days)).strftime("%Y%m%d%H%M%SZ")

    def issue(name, start, end):
        openssl("ca", "-batch", "-config", "ca.cnf", "-selfsign", "-keyfile", "relay.key",
                "-in", "relay.csr", "-out", name, "-notext", "-startdate", date(start), "-enddate", date(end))
        return context("relay.key", name)

    return pin, trusted, issue("relay.pem", -1, 1), issue("expired.pem", -3, -1), issue("future.pem", 1, 3)


def handshake(conn, header, value, bad_accept):
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = conn.recv(4096)
        assert chunk and len(head) < 16384, head
        head += chunk
    lines = head.decode("ascii").split("\r\n")
    assert lines[:2] == ["GET /control?slot=A2 HTTP/1.1", "Host: relay.invalid:9443"], lines
    if header:
        assert lines.count(f"{header}: {value}") == 1
    key, = (v.split(": ", 1)[1] for v in lines if v.startswith("Sec-WebSocket-Key: "))
    digest = hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    accept = b"wrong" if bad_accept else base64.b64encode(digest)
    conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                 b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n\x81\x03one\x81\x03two")
    if not bad_accept:
        assert conn.recv(1) == b"\x88"  # Client closed the upgraded WebSocket.


def exercise(root, cmd, creds=None):
    pin = ""
    if creds:
        pin, trusted, relay, expired, future = creds
        subprocess.run([*cmd, "flight", "0", pin], cwd=root, stdin=subprocess.DEVNULL, timeout=20, check=True)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)

        def case(mode, ctx=None, expected="", name="X-Relay-Id", value="a-1"):
            argv = [*cmd, mode, str(listener.getsockname()[1]), pin, name, value, expected]
            with subprocess.Popen(argv, cwd=root) as client:
                try:
                    raw, _ = listener.accept()
                    with raw:
                        raw.settimeout(5)
                        if ctx and expected:
                            try:
                                with ctx.wrap_socket(raw, server_side=True) as conn:
                                    assert not conn.recv(1), "failed trust check sent HTTP data"
                            except (ssl.SSLError, ConnectionError):
                                pass
                        elif mode == "bad-accept" or not expected:
                            with ctx.wrap_socket(raw, server_side=True) if ctx else raw as conn:
                                handshake(conn, name, value, mode == "bad-accept")
                        else:
                            assert not raw.recv(1), "invalid handshake sent bytes"
                    assert client.wait(timeout=10) == 0, argv
                finally:
                    if client.poll() is None:
                        client.kill()

        case("plain")
        if not creds:
            return
        case("plain", name="", value="")
        case("tls-first", relay)
        case("tls-second", relay)
        case("tls-ca", trusted)
        case("tls-no-fallback", trusted, "pin or validity check failed")
        case("tls-expired", expired, "pin or validity check failed")
        case("tls-future", future, "pin or validity check failed")
        case("tls-insecure", relay, "pins require verification")
        case("tls-many", relay, "one or two SPKI pins")
        case("tls-length", relay, "32 bytes")
        case("bad-accept", expected="Accept mismatch")
        case("scheme", expected="scheme")
        case("target", expected="path")
        case("host", expected="host")
        for name, value in [("", "value"), ("Bad Name", "v"), ("X-Id", "a\r\nHost: other"),
                            ("hOsT", "v"), ("Sec-WebSocket-Key", "v"), ("Content-Length", "1"),
                            ("Transfer-Encoding", "chunked"), ("X-Id", "a" * 16384)]:
            case("header", expected="handshake", name=name, value=value)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    ap.add_argument("--aarch64", action="store_true", help="also run the client with QEMU")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        creds = certificates(root)
        src = Path(__file__).parent / "fixtures/relay_transport.swt"
        for target in (["x86_64", "aarch64"] if args.aarch64 else ["x86_64"]):
            exe = root / target
            subprocess.run([args.compiler, "build", src, "--release", "--no-cache", "--human",
                            "--target", target + "-linux", "-o", exe], check=True, timeout=90)
            qemu = os.environ.get("SWEAT_QEMU_AARCH64") or shutil.which("qemu-aarch64-static") or "qemu-aarch64"
            prefix = [qemu] if target == "aarch64" else []
            exercise(root, [*prefix, exe], creds)
            print(target, "pinned TLS verification, rotation, WebSocket handoff, timeouts and read-ahead passed")


if __name__ == "__main__":
    main()
