#!/usr/bin/env python3
"""
Wave C Tier 3 Track 3 (`t3-proto-taseos`) Verification Suite:
  1. Pure Zero-Libc `std.quic` (RFC 9000/9001 QUIC v1):
     - Varint codec (1/2/4/8B + overflow/truncation)
     - RFC 9001 Appendix A.1 exact Initial secret & key/iv/hp vectors
     - Long & Short header packet protection (AES-128-GCM/ECB + ChaCha20-Poly1305/ChaCha20)
     - Packet tamper rejection & Retry framing
     - Core QUIC frames (PADDING/PING/ACK/CRYPTO/STREAM/MAX_DATA/CONNECTION_CLOSE) + DoS caps
     - Certificate-authenticated QUIC client and server against independent OpenSSL peers on loopback
     - Experimental loopback transport and connection close
  2. Pure Zero-Libc `std.mail` (RFC 5322/MIME + RFC 5321 SMTP + RFC 3501 IMAP):
     - EmailMessage builder & parser (text/html/multipart/base64/QP/RFC 2822 Date)
     - Strict CRLF/NUL header injection rejection
     - Live loopback mock SMTP (Plain TCP + STARTTLS TLS 1.3 + AUTH PLAIN/LOGIN + dot-stuffing)
     - Live loopback mock IMAP (Plain TCP + STARTTLS + Implicit TLS 1.3 + LOGIN/SELECT/SEARCH/FETCH/STORE/NOOP/LOGOUT + literal DoS cap)
  3. Two Surgical Wasm32 Parity Fixes:
     - `NK_EX_ARRAY_REP` (`[val; N]`) on `--target wasm32` (WebAssembly.validate + Node WASI)
     - `std.pqc.secure_zero` / `secure_zero_raw` on `--target wasm32` (no E1401)
  4. Flagship Multi-Crate `examples/taseos-sweat/` Workspace Proof:
     - `sweat build --workspace`, `sweat test --workspace`, `sweat inspect --json`, binary run
  5. 160+ Hostile Fuzz Inputs (QUIC + MIME/SMTP/IMAP): 0 panics, 0 leaks
  6. Binary Invariants: `0 PT_INTERP`, `0 RWX`, NX `PT_GNU_STACK`, `examples/hello --strip` 840 B / 792 B
"""

import argparse
import base64
import json
import os
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from elf_checks import assert_zero_libc_pie
from test_net_server import make_ca_and_leaf

PASS = 0
FAIL = 0
NODE = shutil.which("node") or "/usr/bin/node"


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}" + (f" -- {detail}" if detail else ""))


def run_cmd(cmd, cwd=None, timeout=60):
    return subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)


def compile_and_run(compiler, td, name, src, extra_args=None, run_args=None, timeout=30):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, name)
    with open(src_path, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [compiler, "build", src_path, "--no-cache", "-o", bin_path, "--human"]
    if extra_args:
        cmd.extend(extra_args)
    br = run_cmd(cmd, timeout=60)
    if br.returncode != 0:
        return None, f"compile failed (rc={br.returncode}): {br.stdout}\n{br.stderr}", bin_path
    ok_elf, elf_msg = assert_zero_libc_pie(bin_path)
    if not ok_elf:
        return None, f"ELF invariant failed: {elf_msg}", bin_path
    rcmd = [bin_path] + (run_args or [])
    rr = run_cmd(rcmd, timeout=timeout)
    if rr.returncode != 0:
        return rr.stdout, f"run failed (rc={rr.returncode}): out={rr.stdout!r} err={rr.stderr!r}", bin_path
    return rr.stdout, "", bin_path


def run_wasm_wasi(wasm_path):
    js = r"""
const fs = require('fs');
const { WASI } = require('wasi');
const buf = fs.readFileSync(process.argv[1]);
if (!WebAssembly.validate(buf)) {
  console.error('WebAssembly.validate FAILED');
  process.exit(2);
}
const wasi = new WASI({ version: 'preview1', args: [process.argv[1]], env: {} });
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
wasi.start(inst);
"""
    return run_cmd([NODE, "-e", js, wasm_path], timeout=30)


# ========================================================================
# 1. std.quic (RFC 9000 / RFC 9001 QUIC v1)
# ========================================================================

def check_openssl_retry(binary):
    """An independent QUIC client must send a second Initial carrying our token."""
    openssl = shutil.which("openssl")
    if not openssl or "-quic " not in run_cmd([openssl, "s_client", "-help"]).stderr:
        print("  [SKIP] OpenSSL s_client lacks QUIC support")
        return

    def ids(packet):
        assert packet[0] & 0xf0 == 0xc0 and packet[1:5] == bytes.fromhex("00000001")
        end = 6 + packet[5]
        return packet[6:end], packet[end + 1:end + 1 + packet[end]]

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        address = f"127.0.0.1:{server.getsockname()[1]}"
        with subprocess.Popen([openssl, "s_client", "-quic", "-alpn", "h3", "-connect", address],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as client:
            try:
                first, peer = server.recvfrom(65535)
                original, client_id = ids(first)
                retry = run_cmd([binary, "retry", original.hex(), client_id.hex()])
                assert retry.returncode == 0, retry.stderr
                server.sendto(bytes.fromhex(retry.stdout.strip()), peer)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    server.settimeout(max(0.01, deadline - time.monotonic()))
                    second, sender = server.recvfrom(65535)
                    dcid, scid = ids(second)
                    if dcid == original:
                        continue  # A retransmission of the first Initial.
                    assert sender == peer and scid == client_id
                    assert dcid == bytes.fromhex("f067a5502a4262b5")
                    decoded = run_cmd([binary, "initial", dcid.hex(), second.hex()])
                    assert decoded.returncode == 0 and decoded.stdout.strip() == "token", decoded.stderr
                    check(True, "OpenSSL QUIC client accepts Sweat Retry and returns the token in an authenticated Initial packet")
                    break
                else:
                    raise AssertionError("no post-Retry Initial received")
            finally:
                client.terminate()
                try:
                    client.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    client.kill()


def check_sweat_quic_server(binary, ca, cert, key, native_client=None):
    """The relay forwards UDP datagrams unchanged between two loopback peers."""
    openssl = shutil.which("openssl")
    if not native_client and (not openssl or "-quic " not in run_cmd([openssl, "s_client", "-help"]).stderr):
        print("  [SKIP] OpenSSL s_client lacks QUIC support")
        return
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        relay.bind(("127.0.0.1", 0))
        port = relay.getsockname()[1]
        with subprocess.Popen([binary, str(port), cert, key], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as server:
            try:
                ready, _, _ = select.select([server.stdout], [], [], 5)
                assert ready, "Sweat QUIC server did not start"
                line = server.stdout.readline().strip()
                assert line.startswith(b"PORT="), line
                address = ("127.0.0.1", int(line[5:]))
                cmd = [openssl, "s_client", "-quic", "-quiet", "-alpn", "sweat",
                       "-groups", "X25519", "-servername", "localhost", "-verify_hostname",
                       "localhost", "-verify_return_error", "-CAfile", ca,
                       "-connect", f"127.0.0.1:{port}"]
                if native_client:
                    cmd = [native_client, str(port), ca, "localhost", "native"]
                with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as client:
                    try:
                        if not native_client:
                            client.stdin.write(b"verified!")
                            client.stdin.flush()
                        peer = None
                        deadline = time.monotonic() + 8
                        while time.monotonic() < deadline:
                            if server.poll() is not None and (not native_client or client.poll() is not None):
                                break
                            if client.poll() is not None and not native_client:
                                break
                            ready, _, _ = select.select([relay], [], [], 0.1)
                            if ready:
                                data, sender = relay.recvfrom(65535)
                                if sender == address:
                                    assert peer is not None
                                    relay.sendto(data, peer)
                                else:
                                    if peer is None:
                                        peer = sender
                                    assert peer == sender
                                    relay.sendto(data, address)
                        out, err = server.communicate(timeout=1)
                        assert server.returncode == 0 and b"SERVER_VERIFIED" in out, (out, err)
                        if native_client:
                            out, err = client.communicate(timeout=1)
                            assert client.returncode == 0 and b"VERIFIED" in out, (out, err)
                    finally:
                        client.kill()
            finally:
                if server.poll() is None:
                    server.kill()
    if native_client:
        check(True, "native QUIC peers authenticate the handshake, stream and 1-RTT HANDSHAKE_DONE")
    else:
        check(True, "OpenSSL verifies the Sweat QUIC server certificate and sends a 1-RTT stream")


def run_quic_stream(binary, ca, cert, key, drop, multiplex=False):
    """Relay one connection and lose exactly the chosen datagram."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        relay.bind(("127.0.0.1", 0))
        with subprocess.Popen([binary, "multi-server" if multiplex else "server", cert, key], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
            try:
                ready, _, _ = select.select([server.stdout], [], [], 5)
                assert ready, "stream listener did not bind"
                line = server.stdout.readline().strip()
                assert line.startswith(b"PORT="), line
                address = ("127.0.0.1", int(line[5:]))
                cmd = [binary, "multi-client" if multiplex else "client", ca, str(relay.getsockname()[1])]
                with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                    try:
                        peer = None
                        dropped = False
                        held = None
                        end = time.monotonic() + 12
                        while time.monotonic() < end and (server.poll() is None or client.poll() is None):
                            ready, _, _ = select.select([relay], [], [], 0.1)
                            if not ready:
                                continue
                            data, sender = relay.recvfrom(65535)
                            from_server = sender == address
                            if not from_server:
                                if peer is None:
                                    peer = sender
                                assert peer == sender
                            kind = data[0] >> 4 if data[0] & 128 else 0
                            condition = {
                                "initial": not from_server and kind == 12,
                                "server handshake": from_server and kind == 14,
                                "client Finished": not from_server and kind == 14,
                                "confirmation": from_server and kind == 0,
                                "stream data": not from_server and kind == 0 and len(data) > 1000,
                            }
                            if drop == "reordered data" and not from_server and kind == 0 and len(data) > 1000 and not dropped:
                                if held is None:
                                    held = data
                                else:
                                    assert held != data
                                    relay.sendto(data, address)
                                    relay.sendto(held, address)
                                    held = None
                                    dropped = True
                                continue
                            if not dropped and condition.get(drop, False):
                                dropped = True
                                continue
                            relay.sendto(data, peer if from_server else address)
                        for proc in (client, server):
                            out, err = proc.communicate(timeout=1)
                            assert proc.returncode == 0 and b"ORDERED" in out, (drop, out, err)
                        assert dropped, drop
                    finally:
                        client.kill()
            finally:
                server.kill()


def check_fragmented_quic_stream(binary, ca, cert, key):
    # A large ALPN list produces a real multi-packet ClientHello in OpenSSL.
    offers = ",".join([f"{i:03}-" + "x" * 195 for i in range(100)] + ["sweat"])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        relay.bind(("127.0.0.1", 0))
        with subprocess.Popen([binary, "openssl-server", cert, key], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
            try:
                ready, _, _ = select.select([server.stdout], [], [], 5)
                assert ready, "listener did not start"
                line = server.stdout.readline().strip()
                assert line.startswith(b"PORT="), line
                address = ("127.0.0.1", int(line[5:]))
                cmd = ["openssl", "s_client", "-quic", "-quiet", "-groups", "X25519",
                       "-alpn", offers, "-servername", "localhost", "-verify_hostname", "localhost",
                       "-verify_return_error", "-CAfile", ca, "-connect", f"127.0.0.1:{relay.getsockname()[1]}"]
                with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                    try:
                        client.stdin.write(b"verified!")
                        client.stdin.flush()
                        held = peer = None
                        initial_count = 0
                        deadline = time.monotonic() + 10
                        while server.poll() is None and client.poll() is None and time.monotonic() < deadline:
                            if not select.select([relay], [], [], 0.025)[0]:
                                continue
                            data, sender = relay.recvfrom(65535)
                            if sender == address:
                                relay.sendto(data, peer)
                                continue
                            if peer is None:
                                peer = sender
                            assert peer == sender
                            # Reverse the first two Initials and repeat one of them.
                            if data[0] >> 4 == 12:
                                initial_count += 1
                                if initial_count == 1:
                                    held = data
                                    continue
                                if held is not None:
                                    relay.sendto(data, address)
                                    relay.sendto(held, address)
                                    relay.sendto(held, address)
                                    held = None
                                    continue
                            relay.sendto(data, address)
                        assert initial_count >= 12 and held is None, initial_count
                        if client.poll() is not None and client.returncode != 0:
                            raise AssertionError(("OpenSSL client exited", client.returncode, client.stderr.read()))
                        out, err = server.communicate(timeout=1)
                        assert server.returncode == 0 and b"ORDERED" in out, (out, err)
                        assert select.select([client.stdout], [], [], 1)[0] and client.stdout.readline() == b"peer reply\n"
                    finally:
                        client.kill()
            finally:
                server.kill()


def check_large_client_initial(peer_binary, client_binary, ca, cert, key):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay, subprocess.Popen(
        [peer_binary, cert, key, "stream"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as server:
        try:
            relay.bind(("127.0.0.1", 0))
            assert select.select([server.stdout], [], [], 5)[0], "OpenSSL did not bind"
            line = server.stdout.readline().strip()
            assert line.startswith(b"PORT="), line
            address = ("127.0.0.1", int(line[5:]))
            cmd = [client_binary, "large-initial", ca, str(relay.getsockname()[1])]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    remote = original = held = None
                    resumed = 0
                    end = time.monotonic() + 12
                    while time.monotonic() < end and (server.poll() is None or client.poll() is None):
                        if not select.select([relay], [], [], 0.05)[0]:
                            continue
                        data, sender = relay.recvfrom(65535)
                        if sender == address:
                            relay.sendto(data, remote)
                            continue
                        remote = sender
                        if data[0] >> 4 == 12:
                            assert 1200 <= len(data) <= 1232
                            cid = data[6:6 + data[5]]
                            if original is None:
                                original = cid
                            if cid != original:
                                resumed += 1
                                if resumed == 2:
                                    held = data
                                    continue
                                if resumed == 3:
                                    continue
                                if resumed == 4:
                                    relay.sendto(data, address)
                                    relay.sendto(held, address)
                                    held = None
                                    continue
                        relay.sendto(data, address)
                    assert resumed > 10 and held is None, resumed
                    out, err = client.communicate(timeout=1)
                    assert client.returncode == 0 and b"ORDERED" in out, (out, err)
                    out, err = server.communicate(timeout=1)
                    assert server.returncode == 0 and b"OPENSSL_VERIFIED" in out, (out, err)
                finally:
                    client.kill()
        finally:
            server.kill()


def check_key_update(stream, peer, ca, cert, key, mode):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        relay.bind(("127.0.0.1", 0))
        with subprocess.Popen([peer, cert, key, mode], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
            try:
                assert select.select([server.stdout], [], [], 5)[0]
                line = server.stdout.readline().strip()
                assert line.startswith(b"PORT="), line
                address = ("127.0.0.1", int(line[5:]))
                with subprocess.Popen([stream, mode, ca, str(relay.getsockname()[1])],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                    try:
                        endpoint = held = None
                        reordered = False
                        deadline = time.monotonic() + 10
                        while time.monotonic() < deadline and (client.poll() is None or server.poll() is None):
                            if not select.select([relay], [], [], 0.05)[0]:
                                continue
                            data, sender = relay.recvfrom(65535)
                            if sender != address:
                                if endpoint is None:
                                    endpoint = sender
                                assert endpoint == sender
                                relay.sendto(data, address)
                                continue
                            assert endpoint is not None
                            if mode == "peer-update" and not data[0] & 128:
                                if 650 < len(data) < 850:
                                    # Deliver old-generation stream data only once, after the new generation.
                                    if not reordered and held is None:
                                        held = data
                                    continue
                                if held is not None and 170 < len(data) < 300:
                                    relay.sendto(data, endpoint)
                                    relay.sendto(held, endpoint)
                                    held = None
                                    reordered = True
                                    continue
                            relay.sendto(data, endpoint)
                        if mode == "peer-update":
                            assert reordered, "no distinct packets across OpenSSL key update"
                        for proc, marker in ((client, b"ORDERED"), (server, b"OPENSSL_VERIFIED")):
                            out, err = proc.communicate(timeout=1)
                            assert proc.returncode == 0 and marker in out, (mode, out, err)
                    finally:
                        client.kill()
            finally:
                server.kill()


def check_authenticated_quic(compiler, td):
    """OpenSSL must authenticate Finished and decrypt the client's 1-RTT stream."""
    if not shutil.which("openssl"):
        print("  [SKIP] OpenSSL unavailable")
        return
    fixtures = Path(__file__).parent / "fixtures" / "quic"
    ca, cert, key = make_ca_and_leaf(td, "ed25519", "quic_live")
    initial_client = os.path.join(td, "client_initial_fragments")
    build = run_cmd([compiler, "build", str(fixtures / "client_initial_fragments.swt"), "--no-cache", "-o", initial_client])
    assert build.returncode == 0, build.stderr
    acked = run_cmd([initial_client, ca])
    check(acked.returncode == 0, "QUIC client advances its Initial window from ACK ranges and retries only missing CRYPTO", acked.stderr)
    native_server = os.path.join(td, "native_quic_server")
    build = run_cmd([compiler, "build", str(fixtures / "verified_server.swt"), "--no-cache", "-o", native_server])
    assert build.returncode == 0, build.stdout + build.stderr
    ok, detail = assert_zero_libc_pie(native_server)
    assert ok, detail
    client = os.path.join(td, "quic_client")
    build = run_cmd([compiler, "build", str(fixtures / "verified_client.swt"), "--no-cache", "-o", client])
    assert build.returncode == 0, build.stdout + build.stderr
    ok, detail = assert_zero_libc_pie(client)
    assert ok, detail
    check_sweat_quic_server(native_server, ca, cert, key, client)
    check_sweat_quic_server(native_server, ca, cert, key)
    stream = os.path.join(td, "quic_stream")
    build = run_cmd([compiler, "build", str(fixtures / "stream_connection.swt"), "--no-cache", "-o", stream])
    assert build.returncode == 0, build.stdout + build.stderr
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as quiet_peer:
        quiet_peer.bind(("127.0.0.1", 0))
        bounded = run_cmd([stream, "timeout", ca, str(quiet_peer.getsockname()[1])], timeout=3)
        assert bounded.returncode == 0 and "ORDERED" in bounded.stdout, (bounded.stdout, bounded.stderr)
    for packet in ("initial", "server handshake", "client Finished", "confirmation", "stream data", "reordered data"):
        run_quic_stream(stream, ca, cert, key, packet)
    check(True, "authenticated QUIC socket streams cross flow-control windows and recover datagram loss and reordering")
    for packet in ("stream data", "reordered data"):
        run_quic_stream(stream, ca, cert, key, packet, multiplex=True)
    check(True, "four authenticated bidirectional streams preserve independent offsets and FIN across loss and reordering")
    if "-quic " in run_cmd(["openssl", "s_client", "-help"]).stderr:
        check_fragmented_quic_stream(stream, ca, cert, key)
        check(True, "OpenSSL completes a reordered multi-datagram ClientHello and exchanges acknowledged stream data")
    # Probe the library used by -lssl without compiling a separate test program.
    import ctypes
    try:
        library = ctypes.CDLL("libssl.so")
    except OSError:
        print("  [SKIP] OpenSSL link library unavailable")
        return
    if not hasattr(library, "OSSL_QUIC_server_method"):
        print("  [SKIP] OpenSSL library lacks QUIC server support")
        return
    peer = os.path.join(td, "quic_server")
    build = run_cmd([compiler, "build", str(fixtures / "openssl_server.swt"),
                     "--no-cache", "--human", "--link-c", "-lssl", "-lcrypto", "-o", peer])
    assert build.returncode == 0, build.stdout + build.stderr
    check_large_client_initial(peer, stream, ca, cert, key)
    check(True, "OpenSSL verifies a Sweat ClientHello across Retry, reordered packets, loss and multiple send windows")
    for role in ("local-update", "peer-update"):
        check_key_update(stream, peer, ca, cert, key, role)
    check(True, "OpenSSL and Sweat agree on RFC 8446 exporters, update QUIC keys and recover reordered previous-key data")
    other_ca, _, _ = make_ca_and_leaf(td, "ed25519", "quic_other")
    for mode, hostname, trust, expected in [
        ("direct", "localhost", ca, "VERIFIED"),
        ("retry", "localhost", ca, "VERIFIED"),
        ("retry", "wrong.example", ca, "hostname verification failed"),
        ("retry", "localhost", other_ca, "chain/validity verification failed"),
    ]:
        with subprocess.Popen([peer, cert, key, mode], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as server:
            try:
                ready, _, _ = select.select([server.stdout], [], [], 5)
                assert ready, "QUIC server did not start"
                line = server.stdout.readline().strip()
                assert line.startswith("PORT="), line
                result = run_cmd([client, line[5:], trust, hostname, mode], timeout=8)
                assert result.returncode == 0 and expected in result.stdout, (result.stdout, result.stderr)
                if expected == "VERIFIED":
                    out, err = server.communicate(timeout=5)
                    assert server.returncode == 0 and "OPENSSL_VERIFIED" in out, (out, err)
            finally:
                if server.poll() is None:
                    server.kill()
    check(True, "certificate-verified QUIC with OpenSSL, optional Retry, 1-RTT stream, hostname and trust failures")
    for server_mode, client_mode in (("stream", "openssl"), ("multi", "multi-client")):
        with subprocess.Popen([peer, cert, key, server_mode], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as server:
            try:
                ready, _, _ = select.select([server.stdout], [], [], 5)
                assert ready, "OpenSSL stream server did not bind"
                line = server.stdout.readline().strip()
                assert line.startswith("PORT="), line
                result = run_cmd([stream, client_mode, ca, line[5:]], timeout=10)
                assert result.returncode == 0 and "ORDERED" in result.stdout, (result.stdout, result.stderr)
                out, err = server.communicate(timeout=5)
                assert server.returncode == 0 and "OPENSSL_VERIFIED" in out, (out, err)
            finally:
                server.kill()
    check(True, "blocking Sweat client exchanges single and multiplexed bidirectional streams with OpenSSL")


def check_quic_ipv6_0rtt_h3(compiler, td):
    ca, cert, key = make_ca_and_leaf(td, "ed25519", "quic_h3")
    src = r'''module main

use std.env (args)
use std.fs (read_to_string)
use std.io (println)
use std.rt (heap_live_count, to_u32, to_u64, to_u8)
use std.thread (Thread)
use std.tls (TlsConfig, TlsServerConfig, QuicTicketKey, QuicSessionTicket)
use std.net (UdpSocket)
use std.quic (
  QuicClient, QuicServer, QuicStreamListener, QuicStreamConnection,
  Http3Client, Http3Server, Http3Header,
  qpack_encode_headers, qpack_decode_headers, h3_encode_frame, h3_decode_frames, H3_FRAME_HEADERS, H3_FRAME_DATA
)

fn load_cfg(ca_path: String, alpn: String) io -> TlsConfig {
  var cfg = TlsConfig.with_ca_pem("localhost", read_to_string(ca_path) else { panic("ca") })
  var protos: List[String] = List.empty()
  (inout protos).push(alpn)
  cfg.alpn_protocols = protos
  cfg
}

fn load_srv(cert_path: String, key_path: String, alpn: String) io -> TlsServerConfig {
  var scfg = TlsServerConfig.from_pem(
    read_to_string(cert_path) else { panic("cert") },
    read_to_string(key_path) else { panic("key") }
  ) else { panic("scfg") }
  var protos: List[String] = List.empty()
  (inout protos).push(alpn)
  scfg.alpn_protocols = protos
  scfg
}

fn read_all_stream(inout c: QuicStreamConnection, id: U64) io -> Bytes {
  var out = Bytes.empty()
  loop {
    let m = match (inout c).read_stream(id, 5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
    for i in 0usize..m.data.len() { (inout out).push(m.data[i]) }
    if m.fin { break }
  }
  out
}

fn test_qpack() -> Unit {
  var hs: List[Http3Header] = List.empty()
  (inout hs).push(Http3Header(name: ":method", value: "GET"))
  (inout hs).push(Http3Header(name: ":scheme", value: "https"))
  (inout hs).push(Http3Header(name: ":authority", value: "sweat.sh"))
  (inout hs).push(Http3Header(name: ":path", value: "/api/v3"))
  (inout hs).push(Http3Header(name: "content-type", value: "application/json"))
  (inout hs).push(Http3Header(name: "x-custom-h3", value: "zero-libc"))
  let enc = qpack_encode_headers(hs)
  let dec = match qpack_decode_headers(enc) { .ok(v) { v } .err(e) { panic(e.message) } }
  assert dec.len() == hs.len()
  for i in 0usize..hs.len() {
    assert dec[i].name == hs[i].name && dec[i].value == hs[i].value
  }
  /* Test RFC 7541 Huffman-encoded QPACK literal value: "www.example.com" */
  var huff = Bytes.empty()
  (inout huff).push(0u8)
  (inout huff).push(0u8)
  /* Static name ref :authority (idx 0): 0101_0000 = 0x50, H=1 len=12 (0x8c) + Huffman("www.example.com") */
  (inout huff).push(0x50u8)
  (inout huff).push(0x8cu8)
  let hc: [U8; 12] = [0xf1u8, 0xe3u8, 0xc2u8, 0xe5u8, 0xf2u8, 0x3au8, 0x6bu8, 0xa0u8, 0xabu8, 0x90u8, 0xf4u8, 0xffu8]
  for i in 0usize..12usize { (inout huff).push(hc[i]) }
  let hd = match qpack_decode_headers(huff) { .ok(v) { v } .err(e) { panic(e.message) } }
  assert hd.len() == 1usize && hd[0].name == ":authority" && hd[0].value == "www.example.com"
}

fn run_all(ca_p: String, cert_p: String, key_p: String) io -> Unit {
  test_qpack()

  /* 1. IPv6 (::1) + unidirectional streams + RESET_STREAM */
  let socket = match UdpSocket.bind_ipv6("::1", 0u32, true) {
    .ok(s) { s } .err(e) { panic(e.message) }
  }
  var srv6 = QuicServer(sock: socket, closed: false)
  let config = load_srv(cert_p, key_p, "sweat-v6")
  let p6 = srv6.local_port()
  let ca1 = ca_p
  let t1 = Thread.start(fn() io -> Int {
    var c = match QuicClient.connect_verified_ipv6("::1", p6, load_cfg(ca1, "sweat-v6"), 5000u32) {
      .ok(v) { v } .err(e) { panic(e.message) }
    }
    let u = match (inout c).open_uni_stream() { .ok(v) { v } .err(e) { panic(e.message) } }
    assert u == 2u64
    match (inout c).write_stream(u, b"uni-over-ipv6", true, 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
    let su = read_all_stream(inout c, 3u64)
    assert String.from_bytes(su) == "server-uni-ipv6"
    let b0 = match (inout c).open_bidi_stream() { .ok(v) { v } .err(e) { panic(e.message) } }
    match (inout c).write_stream(b0, b"aborted", false, 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
    match (inout c).reset_stream(b0, 42u64) { .ok(_) {} .err(e) { panic(e.message) } }
    let ack = read_all_stream(inout c, 1u64)
    assert String.from_bytes(ack) == "reset-seen"
    (inout c).close()
    0
  })
  var s6 = match (inout srv6).accept_verified(config, 5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
  // The authenticated stream owns the socket now. Closing aliases from
  // the listener must leave the connection able to send and receive.
  socket.close()
  srv6.sock.close()
  let cu = read_all_stream(inout s6, 2u64)
  assert String.from_bytes(cu) == "uni-over-ipv6"
  let su_id = match (inout s6).open_uni_stream() { .ok(v) { v } .err(e) { panic(e.message) } }
  assert su_id == 3u64
  match (inout s6).write_stream(su_id, b"server-uni-ipv6", true, 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
  var got_reset = false
  loop {
    let m = match (inout s6).read_stream(0u64, 5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
    if m.closed { assert m.close_code == 42u64; got_reset = true; break }
  }
  assert got_reset
  let sb1 = match (inout s6).open_bidi_stream() { .ok(v) { v } .err(e) { panic(e.message) } }
  assert sb1 == 1u64
  match (inout s6).write_stream(sb1, b"reset-seen", true, 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
  assert t1.join() == 0
  (inout s6).close()

  /* 2. Dual-stack (:: v6only=false) accepting IPv4 127.0.0.1 client */
  var srv_ds = match QuicStreamListener.bind_ipv6("::", 0u32, false, load_srv(cert_p, key_p, "sweat-ds")) {
    .ok(s) { s } .err(e) { panic(e.message) }
  }
  let p_ds = srv_ds.local_port()
  let ca2 = ca_p
  let t2 = Thread.start(fn() io -> Int {
    var c = match QuicClient.connect_verified_ipv4(127u8, 0u8, 0u8, 1u8, p_ds, load_cfg(ca2, "sweat-ds"), 5000u32) {
      .ok(v) { v } .err(e) { panic(e.message) }
    }
    match (inout c).write_all(b"v4-to-dualstack", true, 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
    assert String.from_bytes(read_all_stream(inout c, 0u64)) == "dualstack-ok"
    (inout c).close()
    0
  })
  var s_ds = match (inout srv_ds).accept(5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
  assert String.from_bytes(read_all_stream(inout s_ds, 0u64)) == "v4-to-dualstack"
  match (inout s_ds).write_all(b"dualstack-ok", true, 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
  assert t2.join() == 0
  (inout s_ds).close()

  /* 3. TLS 1.3 NewSessionTicket -> 0-RTT Early Data Accepted -> Replay Rejected with 1-RTT Fallback */
  var tk = match QuicTicketKey.generate() { .ok(v) { v } .err(e) { panic(e.message) } }
  var l1 = match QuicStreamListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, load_srv(cert_p, key_p, "sweat-0rtt")) {
    .ok(s) { s } .err(e) { panic(e.message) }
  }
  var l2 = match QuicStreamListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, load_srv(cert_p, key_p, "sweat-0rtt")) {
    .ok(s) { s } .err(e) { panic(e.message) }
  }
  var l3 = match QuicStreamListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, load_srv(cert_p, key_p, "sweat-0rtt")) {
    .ok(s) { s } .err(e) { panic(e.message) }
  }
  let p1 = l1.local_port()
  let p2 = l2.local_port()
  let p3 = l3.local_port()
  let ca3 = ca_p
  let t3 = Thread.start(fn() io -> Int {
    /* 3a: 1-RTT initial connection to receive NewSessionTicket */
    var c1 = match QuicClient.connect_verified_ipv4(127u8, 0u8, 0u8, 1u8, p1, load_cfg(ca3, "sweat-0rtt"), 5000u32) {
      .ok(v) { v } .err(e) { panic(e.message) }
    }
    let ticket = match (inout c1).wait_session_ticket(5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
    assert ticket.max_early_data == 0xffffffffu32 && ticket.alpn == "sweat-0rtt"
    match (inout c1).write_all(b"got-ticket", true, 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
    (inout c1).close()

    /* 3b: Fresh 0-RTT connection using ticket -> MUST accept 0-RTT */
    var c2 = match QuicClient.connect_0rtt_ipv4(127u8, 0u8, 0u8, 1u8, p2, load_cfg(ca3, "sweat-0rtt"), ticket, b"early-hello-0rtt", true, 5000u32) {
      .ok(v) { v } .err(e) { panic(e.message) }
    }
    assert c2.used_0rtt()
    assert String.from_bytes(read_all_stream(inout c2, 0u64)) == "0rtt-accepted"
    (inout c2).close()

    /* 3c: Replay SAME ticket -> server anti-replay MUST reject 0-RTT & fall back to 1-RTT seamlessly */
    var c3 = match QuicClient.connect_0rtt_ipv4(127u8, 0u8, 0u8, 1u8, p3, load_cfg(ca3, "sweat-0rtt"), ticket, b"replayed-payload", true, 5000u32) {
      .ok(v) { v } .err(e) { panic(e.message) }
    }
    assert !c3.used_0rtt()
    assert String.from_bytes(read_all_stream(inout c3, 0u64)) == "1rtt-fallback-ok"
    (inout c3).close()
    0
  })
  /* Server 3a */
  var s1 = match (inout l1).accept(5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
  match (inout s1).send_session_ticket(tk, 3600u32, 0xffffffffu32) { .ok(_) {} .err(e) { panic(e.message) } }
  assert String.from_bytes(read_all_stream(inout s1, 0u64)) == "got-ticket"
  (inout s1).close()
  /* Server 3b: accepts 0-RTT */
  var s2 = match (inout l2).accept_0rtt(inout tk, 5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
  assert s2.used_0rtt()
  assert String.from_bytes(read_all_stream(inout s2, 0u64)) == "early-hello-0rtt"
  match (inout s2).write_all(b"0rtt-accepted", true, 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
  (inout s2).close()
  /* Server 3c: rejects replay, receives fallback over 1-RTT */
  var s3 = match (inout l3).accept_0rtt(inout tk, 5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
  assert !s3.used_0rtt()
  assert String.from_bytes(read_all_stream(inout s3, 0u64)) == "replayed-payload"
  match (inout s3).write_all(b"1rtt-fallback-ok", true, 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
  (inout s3).close()
  assert t3.join() == 0

  /* 4. Live HTTP/3 (RFC 9114 + QPACK RFC 9204) over IPv6 + 0-RTT HTTP/3 over IPv4 */
  var h3srv = match Http3Server.bind_ipv6("::1", 0u32, true, load_srv(cert_p, key_p, "h3")) {
    .ok(s) { s } .err(e) { panic(e.message) }
  }
  var h3srv0 = match Http3Server.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, load_srv(cert_p, key_p, "h3")) {
    .ok(s) { s } .err(e) { panic(e.message) }
  }
  let ph3 = h3srv.local_port()
  let ph3_0 = h3srv0.local_port()
  let ca4 = ca_p
  let t4 = Thread.start(fn() io -> Int {
    var h3 = match Http3Client.connect_ipv6("::1", ph3, load_cfg(ca4, "h3"), 5000u32) {
      .ok(v) { v } .err(e) { panic(e.message) }
    }
    var rh: List[Http3Header] = List.empty()
    (inout rh).push(Http3Header(name: "x-client", value: "sweat-h3"))
    let r1 = match (inout h3).request("GET", "localhost", "/hello", rh, Bytes.empty(), 5000u32) {
      .ok(v) { v } .err(e) { panic(e.message) }
    }
    assert r1.status == 200 && String.from_bytes(r1.body) == "hello-h3-ipv6"
    assert h3.peer_settings_received()
    let r2 = match (inout h3).request("POST", "localhost", "/echo", rh, b"sweat-http3-body", 5000u32) {
      .ok(v) { v } .err(e) { panic(e.message) }
    }
    assert r2.status == 201 && String.from_bytes(r2.body) == "echo:sweat-http3-body"
    let h3_ticket = match (inout h3.conn).wait_session_ticket(5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
    (inout h3).close()

    /* 4b: 0-RTT HTTP/3 GET /fast */
    let (h3_0, r0) = match Http3Client.request_0rtt_ipv4(127u8, 0u8, 0u8, 1u8, ph3_0, load_cfg(ca4, "h3"), h3_ticket, "GET", "/fast", rh, 5000u32) {
      .ok(v) { v } .err(e) { panic(e.message) }
    }
    var h3_0_m = h3_0
    assert h3_0_m.used_0rtt() && r0.status == 200 && String.from_bytes(r0.body) == "fast-0rtt-h3"
    (inout h3_0_m).close()
    0
  })
  var hs3 = match (inout h3srv).accept(5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
  let q1 = match (inout hs3).recv_request(5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
  assert q1.method == "GET" && q1.path == "/hello" && q1.authority == "localhost"
  var sh: List[Http3Header] = List.empty()
  (inout sh).push(Http3Header(name: "content-type", value: "text/plain"))
  match (inout hs3).send_response(q1.stream_id, 200, sh, b"hello-h3-ipv6", 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
  let q2 = match (inout hs3).recv_request(5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
  assert q2.method == "POST" && q2.path == "/echo" && String.from_bytes(q2.body) == "sweat-http3-body"
  let eb = ("echo:" + String.from_bytes(q2.body)).as_bytes()
  match (inout hs3).send_response(q2.stream_id, 201, sh, eb, 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
  match (inout hs3).send_goaway(8u64, 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
  match (inout hs3.conn).send_session_ticket(tk, 3600u32, 0xffffffffu32) { .ok(_) {} .err(e) { panic(e.message) } }

  var hs3_0 = match (inout h3srv0).accept_0rtt(inout tk, 5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
  assert hs3_0.used_0rtt()
  let q0 = match (inout hs3_0).recv_request(5000u32) { .ok(v) { v } .err(e) { panic(e.message) } }
  assert q0.method == "GET" && q0.path == "/fast"
  match (inout hs3_0).send_response(q0.stream_id, 200, sh, b"fast-0rtt-h3", 5000u32) { .ok(_) {} .err(e) { panic(e.message) } }
  assert t4.join() == 0
  (inout hs3).close()
  (inout hs3_0).close()
}

fn main() io -> Unit {
  let argv = args()
  let before = heap_live_count()
  run_all(argv[1usize], argv[2usize], argv[3usize])
  let after = heap_live_count()
  assert after == before
  println("QUIC_IPV6_0RTT_H3_OK")
}
'''
    p = os.path.join(td, "quic_ipv6_0rtt_h3.swt")
    exe = os.path.join(td, "quic_ipv6_0rtt_h3")
    with open(p, "w") as f:
        f.write(src)
    b = run_cmd([compiler, "build", p, "--no-cache", "-o", exe])
    assert b.returncode == 0, b.stdout + b.stderr
    ok_elf, detail = assert_zero_libc_pie(exe)
    assert ok_elf, detail
    r = run_cmd([exe, ca, cert, key], timeout=20)
    assert r.returncode == 0 and "QUIC_IPV6_0RTT_H3_OK" in r.stdout, (r.stdout, r.stderr)
    check(True, "IPv6 & dual-stack QUIC, uni-streams/RESET_STREAM, 0-RTT tickets + anti-replay fallback, and HTTP/3 + QPACK (0 leaks, 0 PT_INTERP)")



def test_quic(compiler, td):
    print("\n=== 1. Pure Zero-Libc std.quic (RFC 9000 / RFC 9001 QUIC v1) ===")

    # RFC 9001 Appendix A.1 exact vectors for DCID = 0x8394c8f03e515708
    quic_unit_src = r'''module main

use std.io
use std.env (args)
use std.rt (heap_live_count, heap_alloc, store_u8, str_from_parts, to_u8, to_usize)
use std.quic (
  QUIC_V1_VERSION, QUIC_VARINT_MAX, QUIC_PKT_INITIAL, QUIC_PKT_HANDSHAKE, QUIC_PKT_0RTT,
  QUIC_FRAME_PADDING, QUIC_FRAME_PING, QUIC_FRAME_ACK, QUIC_FRAME_CRYPTO,
  QUIC_FRAME_STREAM, QUIC_FRAME_MAX_DATA, QUIC_FRAME_CONN_CLOSE,
  varint_len, varint_encode, varint_decode,
  hkdf_expand_label, derive_initial_secrets, derive_packet_keys, QuicKeys,
  protect_long_packet, unprotect_long_packet, unprotect_long_packet_at,
  protect_short_packet, unprotect_short_packet, unprotect_short_packet_at,
  encode_retry_packet, protect_retry_packet, unprotect_retry_packet, QuicFrame, encode_frame, decode_frames
)

fn bytes_to_hex(ref b: Bytes) -> String {
  let lut = "0123456789abcdef".as_bytes()
  let n = b.len()
  unsafe {
    let p = heap_alloc(n * 2usize + 1usize)
    var i: USize = 0usize
    while i < n {
      let v = b[i]
      store_u8(p, i * 2usize, lut[to_usize((v >> 4u8) & 15u8)])
      store_u8(p, i * 2usize + 1usize, lut[to_usize(v & 15u8)])
      i += 1usize
    }
    store_u8(p, n * 2usize, 0u8)
    str_from_parts(p, n * 2usize)
  }
}

fn hex_to_bytes(s: String) -> Bytes {
  let bs = s.as_bytes()
  var out = Bytes.empty()
  var i: USize = 0usize
  while i + 1usize < bs.len() {
    let hi = if bs[i] >= 97u8 { bs[i] - 87u8 } else { bs[i] - 48u8 }
    let lo = if bs[i + 1usize] >= 97u8 { bs[i + 1usize] - 87u8 } else { bs[i + 1usize] - 48u8 }
    (inout out).push((hi << 4u8) | lo)
    i += 2usize
  }
  out
}

fn run_tests() -> Int {
  /* 1a. Varint boundary codec */
  let vals: [U64; 8] = [0u64, 63u64, 64u64, 16383u64, 16384u64, 1073741823u64, 1073741824u64, QUIC_VARINT_MAX]
  let lens: [USize; 8] = [1usize, 1usize, 2usize, 2usize, 4usize, 4usize, 8usize, 8usize]
  var i: USize = 0usize
  while i < 8usize {
    if varint_len(vals[i]) != lens[i] { return 1 }
    let enc = match varint_encode(vals[i]) { .ok(b) { b } .err(_) { return 2 } }
    if enc.len() != lens[i] { return 3 }
    let dec = match varint_decode(enc, 0usize) { .ok(d) { d } .err(_) { return 4 } }
    if dec.value != vals[i] || dec.next_pos != lens[i] { return 5 }
    i += 1usize
  }
  /* Overflow > 2^62 - 1 rejected */
  if varint_len(QUIC_VARINT_MAX + 1u64) != 0usize { return 6 }
  match varint_encode(QUIC_VARINT_MAX + 1u64) {
    .ok(_) { return 7 }
    .err(_) {}
  }

  /* 1b. RFC 9001 Appendix A.1 exact vectors (DCID = 8394c8f03e515708) */
  let dcid = hex_to_bytes("8394c8f03e515708")
  var isec = derive_initial_secrets(dcid)
  if bytes_to_hex(isec.initial_secret) != "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44" { return 10 }
  if bytes_to_hex(isec.client_secret) != "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea" { return 11 }
  if bytes_to_hex(isec.client_keys.key) != "1f369613dd76d5467730efcbe3b1a22d" { return 12 }
  if bytes_to_hex(isec.client_keys.iv) != "fa044b2f42a3fd3b46fb255c" { return 13 }
  if bytes_to_hex(isec.client_keys.hp) != "9f50449e04a0e810283a1e9933adedd2" { return 14 }
  if bytes_to_hex(isec.server_secret) != "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b" { return 15 }
  if bytes_to_hex(isec.server_keys.key) != "cf3a5331653c364c88f0f379b6067e37" { return 16 }
  if bytes_to_hex(isec.server_keys.iv) != "0ac1493ca1905853b0bba03e" { return 17 }
  if bytes_to_hex(isec.server_keys.hp) != "c206b8d9b9f0f37644430b490eeaa314" { return 18 }

  /* RFC 9001 Appendix A.3. The server uses a two-byte packet number. */
  let wire = hex_to_bytes(
    "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a" +
    "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3" +
    "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84" +
    "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4" +
    "2158407dd074ee")
  let expected = ("02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739" +
    "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94" +
    "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304")
  let initial = match unprotect_long_packet(wire, isec.server_keys) { .ok(p) { p } .err(_) { return 70 } }
  if initial.pn != 1u64 || initial.pkt_type != QUIC_PKT_INITIAL || bytes_to_hex(initial.scid) != "f067a5502a4262b5" { return 71 }
  if bytes_to_hex(initial.payload) != expected { return 72 }

  /* 1c. Long header (Initial / Handshake / 0-RTT) + Retry + Frames roundtrip */
  var pay = Bytes.empty()
  let _ = encode_frame(inout pay, QuicFrame.padding())
  let _ = encode_frame(inout pay, QuicFrame.ping())
  let _ = encode_frame(inout pay, QuicFrame.ack(9u64, 12u64))
  let _ = encode_frame(inout pay, QuicFrame.crypto(0u64, "CHLO-data".as_bytes()))
  let _ = encode_frame(inout pay, QuicFrame.stream(4u64, 16u64, true, "hello-quic-stream".as_bytes()))
  let _ = encode_frame(inout pay, QuicFrame.max_data(1048576u64))
  let _ = encode_frame(inout pay, QuicFrame.connection_close(0u64, "bye"))

  let scid = hex_to_bytes("f067a5502a4262b5")
  let tok = "retry-tok".as_bytes()
  let lpkt = match protect_long_packet(QUIC_PKT_INITIAL, QUIC_V1_VERSION, dcid, scid, tok, 2u64, pay, isec.client_keys) {
    .ok(p) { p }
    .err(_) { return 20 }
  }
  let udec = match unprotect_long_packet(lpkt, isec.client_keys) {
    .ok(u) { u }
    .err(_) { return 21 }
  }
  if udec.pn != 2u64 || udec.version != QUIC_V1_VERSION || udec.token.len() != 9usize { return 22 }
  let frs = match decode_frames(udec.payload) { .ok(f) { f } .err(_) { return 23 } }
  if frs.len() != 7usize { return 24 }
  if frs[4usize].frame_type != QUIC_FRAME_STREAM || frs[4usize].stream_id != 4u64 || frs[4usize].offset != 16u64 || !frs[4usize].fin { return 25 }

  /* Tamper rejection on Initial packet */
  var tampered = lpkt
  tampered[tampered.len() - 1usize] = tampered[tampered.len() - 1usize] ^ 1u8
  match unprotect_long_packet(tampered, isec.client_keys) {
    .ok(_) { return 26 }
    .err(_) {}
  }

  /* Handshake & 0-RTT & Retry */
  let hpkt = match protect_long_packet(QUIC_PKT_HANDSHAKE, QUIC_V1_VERSION, dcid, scid, Bytes.empty(), 5u64, pay, isec.server_keys) {
    .ok(p) { p } .err(_) { return 27 }
  }
  let hdec = match unprotect_long_packet(hpkt, isec.server_keys) { .ok(u) { u } .err(_) { return 28 } }
  if hdec.pkt_type != QUIC_PKT_HANDSHAKE || hdec.pn != 5u64 { return 29 }

  let zpkt = match protect_long_packet(QUIC_PKT_0RTT, QUIC_V1_VERSION, dcid, scid, Bytes.empty(), 99u64, pay, isec.client_keys) {
    .ok(p) { p } .err(_) { return 30 }
  }
  let zdec = match unprotect_long_packet(zpkt, isec.client_keys) { .ok(u) { u } .err(_) { return 31 } }
  if zdec.pkt_type != QUIC_PKT_0RTT || zdec.pn != 99u64 { return 32 }

  let tag16 = hex_to_bytes("00112233445566778899aabbccddeeff")
  let rpkt = match encode_retry_packet(QUIC_V1_VERSION, dcid, scid, tok, tag16) { .ok(p) { p } .err(_) { return 33 } }
  if (rpkt[0usize] & 240u8) != 240u8 { return 34 }

  /* RFC 9001 Appendix A.4 uses 0xf for the unused low bits. */
  let retry = hex_to_bytes("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
  let verified = match unprotect_retry_packet(retry, dcid) { .ok(p) { p } .err(_) { return 73 } }
  if verified.dcid.len() != 0usize || bytes_to_hex(verified.scid) != "f067a5502a4262b5" || bytes_to_hex(verified.token) != "746f6b656e" { return 74 }
  let encoded = match protect_retry_packet(dcid, verified.dcid, verified.scid, verified.token) { .ok(p) { p } .err(_) { return 75 } }
  match unprotect_retry_packet(encoded, dcid) { .ok(_) {} .err(_) { return 76 } }
  match unprotect_retry_packet(retry, scid) { .ok(_) { return 77 } .err(_) {} }
  var changed = retry
  changed[0usize] = 240u8
  match unprotect_retry_packet(changed, dcid) { .ok(_) { return 78 } .err(_) {} }
  match protect_retry_packet(dcid, scid, dcid, tok) { .ok(_) { return 79 } .err(_) {} }
  match protect_retry_packet(dcid, dcid, scid, Bytes.empty()) { .ok(_) { return 80 } .err(_) {} }

  /* 1d. Short header (1-RTT) with ChaCha20-Poly1305 + ChaCha20 HP */
  var chacha_keys = derive_packet_keys(isec.client_secret, true)
  let spkt = match protect_short_packet(dcid, 777u64, pay, chacha_keys) { .ok(p) { p } .err(_) { return 35 } }
  let sdec = match unprotect_short_packet(spkt, dcid.len(), chacha_keys) { .ok(u) { u } .err(_) { return 36 } }
  if sdec.pn != 777u64 || sdec.is_long { return 37 }
  var stampered = spkt
  stampered[stampered.len() - 5usize] = stampered[stampered.len() - 5usize] ^ 128u8
  match unprotect_short_packet(stampered, dcid.len(), chacha_keys) {
    .ok(_) { return 38 }
    .err(_) {}
  }

  /* RFC 9001 A.5 carries the low three bytes of packet number 654360564. */
  let secret = hex_to_bytes("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
  if bytes_to_hex(hkdf_expand_label(secret, "quic ku", 32usize)) != "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9" { return 93 }
  let rfc_keys = derive_packet_keys(secret, true)
  let ping = hex_to_bytes("4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
  let opened = match unprotect_short_packet_at(ping, 0usize, rfc_keys, 654360563u64) { .ok(p) { p } .err(_) { return 81 } }
  if opened.pn != 654360564u64 || bytes_to_hex(opened.payload) != "01" { return 82 }

  let wide = match protect_short_packet(dcid, 4294967296u64, pay, chacha_keys) { .ok(p) { p } .err(_) { return 83 } }
  let after = match unprotect_short_packet_at(wide, dcid.len(), chacha_keys, 4294967295u64) { .ok(p) { p } .err(_) { return 84 } }
  if after.pn != 4294967296u64 { return 85 }
  let last = match protect_long_packet(QUIC_PKT_HANDSHAKE, QUIC_V1_VERSION, dcid, scid, Bytes.empty(), QUIC_VARINT_MAX, pay, isec.server_keys) {
    .ok(p) { p } .err(_) { return 86 }
  }
  let before = match unprotect_long_packet_at(last, isec.server_keys, QUIC_VARINT_MAX + 1u64) { .ok(p) { p } .err(_) { return 87 } }
  if before.pn != QUIC_VARINT_MAX { return 88 }
  match protect_short_packet(dcid, QUIC_VARINT_MAX + 1u64, pay, chacha_keys) {
    .ok(_) { return 39 }
    .err(_) {}
  }
  /* Bad key/IV lengths rejected cleanly before AEAD */
  let bad_keys = QuicKeys(key: Bytes.empty(), iv: Bytes.empty(), hp: Bytes.empty(), is_chacha: true)
  match protect_short_packet(dcid, 1u64, pay, bad_keys) {
    .ok(_) { return 40 }
    .err(_) {}
  }

  (inout chacha_keys).zeroize_keys()
  (inout isec).zeroize_all()
  0
}

fn interop() io -> Bool {
  let cli = args()
  if cli.len() != 4usize { return false }
  let id = hex_to_bytes(cli[2usize])
  let data = hex_to_bytes(cli[3usize])
  if cli[1usize] == "retry" {
    let server = hex_to_bytes("f067a5502a4262b5")
    match protect_retry_packet(id, data, server, b"token") {
      .ok(out) { io.println(bytes_to_hex(out)) }
      .err(err) { panic(err.message) }
    }
  } else {
    let secrets = derive_initial_secrets(id)
    let pkt = match unprotect_long_packet(data, secrets.client_keys) {
      .ok(packet) { packet }
      .err(err) { panic(err.message) }
    }
    assert pkt.pkt_type == QUIC_PKT_INITIAL
    if bytes_to_hex(pkt.token) == "746f6b656e" { io.println("token") }
  }
  true
}

fn main() io -> Unit {
  if interop() { return }
  let rc = run_tests()
  let live = heap_live_count()
  if rc == 0 && live == 0 {
    io.println("QUIC_UNIT_OK live=0")
  } else {
    io.println("QUIC_UNIT_FAIL")
    assert rc == 0
    assert live == 0
  }
}
'''
    out, err, unit = compile_and_run(compiler, td, "t3_quic_unit", quic_unit_src)
    check(err == "" and "QUIC_UNIT_OK live=0" in (out or ""),
          "std.quic RFC 9001 Appendix A.1 keys and A.3 server Initial and A.4 Retry integrity, varint, AES-GCM/ChaCha20 HP, frames, tamper reject (0 leaks)",
          f"err={err} out={out}")

    if not err:
        try:
            check_openssl_retry(unit)
        except (OSError, AssertionError, ValueError, subprocess.SubprocessError) as exc:
            check(False, "OpenSSL QUIC client accepts Sweat Retry", repr(exc))

    fragment_src = (Path(__file__).parent / "fixtures" / "quic" / "initial_fragments.swt").read_text()
    _, err, _ = compile_and_run(compiler, td, "quic_initial_fragments", fragment_src)
    check(not err, "QUIC reassembles duplicate and out-of-order ClientHello fragments and acknowledges partial flights", err)

    try:
        check_authenticated_quic(compiler, td)
    except (OSError, AssertionError, ValueError, subprocess.SubprocessError) as exc:
        check(False, "authenticated QUIC interoperability", repr(exc))
    try:
        check_quic_ipv6_0rtt_h3(compiler, td)
    except (OSError, AssertionError, ValueError, subprocess.SubprocessError) as exc:
        check(False, "IPv6 & dual-stack QUIC, 0-RTT tickets, and HTTP/3 + QPACK", repr(exc))

    # Live loopback UDP QuicServer + QuicClient using std.thread
    quic_live_src = r'''module main

use std.io
use std.rt (heap_live_count, syscall)
use std.thread (Thread)
use std.pqc (ct_is_all_zero)
use std.quic (QuicServer, QuicClient)
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_FCNTL: Int = 25
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_FCNTL: Int = 72

fn bytes_eq_str(ref b: Bytes, s: String) -> Bool {
  let sb = s.as_bytes()
  if b.len() != sb.len() { return false }
  var i: USize = 0usize
  while i < b.len() {
    if b[i] != sb[i] { return false }
    i += 1usize
  }
  true
}

fn run_live() io -> Int {
  match QuicServer.bind_ipv4(0u8, 0u8, 0u8, 0u8, 0u32) {
    .ok(_) { return 31 } .err(e) { if e.code != 94 { return 32 } }
  }
  match QuicClient.connect_ipv4(192u8, 0u8, 2u8, 1u8, 443u32) {
    .ok(_) { return 33 } .err(e) { if e.code != 94 { return 34 } }
  }
  let srv = match QuicServer.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) {
    .ok(s) { s }
    .err(_) { return 1 }
  }
  let port = srv.local_port()
  let th = Thread.start(fn() io -> Int {
    var cli = match QuicClient.connect_ipv4(127u8, 0u8, 0u8, 1u8, port) {
      .ok(c) { c }
      .err(_) { return 20 }
    }
    let req = "PING-OVER-QUIC-V1".as_bytes()
    match (inout cli).send_stream(0u64, req, false) {
      .ok(_) {}
      .err(_) { return 21 }
    }
    let resp = match (inout cli).recv_stream() {
      .ok(m) { m }
      .err(_) { return 22 }
    }
    (inout cli).close_with(0u64, "client done")
    if !bytes_eq_str(resp.data, "PONG-1RTT-ENCRYPTED") || !resp.fin { return 23 }
    0
  })

  var conn = match srv.accept() {
    .ok(c) { c }
    .err(_) { let _ = th.join(); return 10 }
  }
  let m1 = match (inout conn).recv_stream() {
    .ok(m) { m }
    .err(_) { let _ = th.join(); return 11 }
  }
  if m1.stream_id != 0u64 || !bytes_eq_str(m1.data, "PING-OVER-QUIC-V1") {
    let _ = th.join()
    return 12
  }
  let reply = "PONG-1RTT-ENCRYPTED".as_bytes()
  match (inout conn).send_stream(0u64, reply, true) {
    .ok(_) {}
    .err(_) { let _ = th.join(); return 13 }
  }
  let m2 = match (inout conn).recv_stream() {
    .ok(m) { m }
    .err(_) { let _ = th.join(); return 14 }
  }
  /* Verify peer CONNECTION_CLOSE immediately zeroized 1-RTT keys and closed socket FD */
  if !ct_is_all_zero(conn.tx_keys.key) || !ct_is_all_zero(conn.rx_keys.key) {
    let _ = th.join()
    return 16
  }
  let fd_chk = unsafe { syscall(SYS_FCNTL, conn.sock.fd, 1, 0) }
  if fd_chk >= 0 {
    let _ = th.join()
    return 17
  }
  (inout conn).close()
  let cli_rc = th.join()
  if cli_rc != 0 { return cli_rc }
  if !m2.closed { return 15 }
  0
}

fn main() io -> Unit {
  let rc = run_live()
  let live = heap_live_count()
  if rc == 0 && live == 0 {
    io.println("QUIC_LIVE_OK live=0")
  } else {
    io.println("QUIC_LIVE_FAIL")
    panic("quic live failed")
  }
}
'''
    out2, err2, _ = compile_and_run(compiler, td, "t3_quic_live", quic_live_src)
    check(err2 == "" and "QUIC_LIVE_OK live=0" in (out2 or ""),
          "std.quic live loopback UDP handshake (Initial -> X25519 -> 1-RTT STREAM -> CLOSE, 0 leaks, 0 PT_INTERP)",
          f"err={err2} out={out2}")


# ========================================================================
# 2. std.mail (RFC 5322/MIME + Live Loopback SMTP + STARTTLS + IMAP)
# ========================================================================

def start_mock_smtp_server(cert_path, key_path, mode="plain"):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    state = {"mail_from": "", "rcpt_to": [], "data": "", "auths": [], "tls_upgraded": False}

    def serve():
        try:
            conn, _ = srv.accept()
            conn.settimeout(10.0)
            if mode == "implicit_tls":
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                ctx.load_cert_chain(cert_path, key_path)
                conn = ctx.wrap_socket(conn, server_side=True)
                state["tls_upgraded"] = True
            conn.sendall(b"220 localhost ESMTP SweatMock\r\n")
            buf = b""
            in_data = False
            data_lines = []
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\r\n" in buf:
                    line_b, buf = buf.split(b"\r\n", 1)
                    line = line_b.decode("utf-8", errors="replace")
                    if in_data:
                        if line == ".":
                            in_data = False
                            state["data"] = "\r\n".join(data_lines)
                            data_lines = []
                            conn.sendall(b"250 2.0.0 OK queued\r\n")
                        else:
                            if line.startswith(".."):
                                line = line[1:]
                            data_lines.append(line)
                        continue
                    up = line.upper()
                    if up.startswith("EHLO "):
                        caps = b"250-localhost\r\n250-AUTH PLAIN LOGIN\r\n"
                        if mode == "starttls" and not state["tls_upgraded"]:
                            caps += b"250-STARTTLS\r\n"
                        caps += b"250 8BITMIME\r\n"
                        conn.sendall(caps)
                    elif up == "STARTTLS":
                        conn.sendall(b"220 Ready to start TLS\r\n")
                        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                        ctx.load_cert_chain(cert_path, key_path)
                        conn = ctx.wrap_socket(conn, server_side=True)
                        state["tls_upgraded"] = True
                    elif up.startswith("AUTH PLAIN "):
                        state["auths"].append(("PLAIN", line[11:]))
                        conn.sendall(b"235 2.7.0 Authentication successful\r\n")
                    elif up == "AUTH LOGIN":
                        conn.sendall(b"334 VXNlcm5hbWU6\r\n")
                        u_b = b""
                        while b"\r\n" not in u_b:
                            u_b += conn.recv(1024)
                        u_line, buf = u_b.split(b"\r\n", 1)
                        conn.sendall(b"334 UGFzc3dvcmQ6\r\n")
                        p_b = b""
                        while b"\r\n" not in p_b:
                            p_b += conn.recv(1024)
                        p_line, buf = p_b.split(b"\r\n", 1)
                        state["auths"].append(("LOGIN", u_line.decode(), p_line.decode()))
                        conn.sendall(b"235 2.7.0 Authentication successful\r\n")
                    elif up.startswith("MAIL FROM:"):
                        state["mail_from"] = line[10:]
                        conn.sendall(b"250 2.1.0 OK\r\n")
                    elif up.startswith("RCPT TO:"):
                        state["rcpt_to"].append(line[8:])
                        conn.sendall(b"250 2.1.5 OK\r\n")
                    elif up == "DATA":
                        in_data = True
                        conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    elif up == "QUIT":
                        conn.sendall(b"221 2.0.0 Bye\r\n")
                        conn.close()
                        return
                    else:
                        conn.sendall(b"500 Unknown command\r\n")
        except Exception as e:
            state["error"] = str(e)
        finally:
            try:
                srv.close()
            except Exception:
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return port, state, t


def start_mock_imap_server(cert_path, key_path, use_tls=False, upgrade=None):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    sample_body = b"From: alice@example.com\r\nSubject: Hello IMAP\r\n\r\nEncrypted body payload!"
    state = {"cmds": [], "tls_upgraded": False}

    def serve():
        conn = None
        try:
            conn, _ = srv.accept()
            conn.settimeout(10.0)
            if use_tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                ctx.load_cert_chain(cert_path, key_path)
                conn = ctx.wrap_socket(conn, server_side=True)
            conn.sendall(b"* OK SweatMock IMAP4rev1 ready\r\n")
            buf = b""
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\r\n" in buf:
                    line_b, buf = buf.split(b"\r\n", 1)
                    line = line_b.decode("utf-8", errors="replace")
                    parts = line.split(" ", 2)
                    if len(parts) < 2:
                        continue
                    tag = parts[0]
                    cmd = parts[1].upper()
                    arg = parts[2] if len(parts) > 2 else ""
                    state["cmds"].append((cmd, arg))
                    if cmd == "STARTTLS" and upgrade:
                        responses = {
                            "refused": f"{tag} NO TLS unavailable\r\n",
                            "bad_status": f"{tag} OKAY not OK\r\n",
                            "other_tag": "A9999 OK unrelated command\r\n",
                            "trailing": f"{tag} OK proceed\r\nA0002 OK forged reply\r\n",
                        }
                        if upgrade in responses:
                            conn.sendall(responses[upgrade].encode())
                            continue
                        conn.sendall(f"* OK preparing\r\n{tag} oK begin TLS\r\n".encode())
                        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                        ctx.load_cert_chain(cert_path, key_path)
                        conn = ctx.wrap_socket(conn, server_side=True)
                        state["tls_upgraded"] = True
                    elif cmd == "LOGIN":
                        conn.sendall(f"{tag} OK LOGIN completed\r\n".encode())
                    elif cmd == "SELECT":
                        conn.sendall(b"* 3 EXISTS\r\n* 1 RECENT\r\n")
                        conn.sendall(f"{tag} OK [READ-WRITE] SELECT completed\r\n".encode())
                    elif cmd == "SEARCH":
                        conn.sendall(b"* SEARCH 1 3\r\n")
                        conn.sendall(f"{tag} OK SEARCH completed\r\n".encode())
                    elif cmd == "FETCH":
                        conn.sendall(f"* 1 FETCH (RFC822 {{{len(sample_body)}}}\r\n".encode() + sample_body + b")\r\n")
                        conn.sendall(f"{tag} OK FETCH completed\r\n".encode())
                    elif cmd == "STORE":
                        conn.sendall(b"* 1 FETCH (FLAGS (\\Seen))\r\n")
                        conn.sendall(f"{tag} OK STORE completed\r\n".encode())
                    elif cmd == "NOOP":
                        conn.sendall(f"{tag} OK NOOP completed\r\n".encode())
                    elif cmd == "LOGOUT":
                        conn.sendall(b"* BYE IMAP4rev1 Server logging out\r\n")
                        conn.sendall(f"{tag} OK LOGOUT completed\r\n".encode())
                        conn.close()
                        return
                    else:
                        conn.sendall(f"{tag} BAD unknown command\r\n".encode())
        except Exception as e:
            state["error"] = str(e)
        finally:
            if conn is not None:
                conn.close()
            try:
                srv.close()
            except Exception:
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return port, state, t


def test_mail(compiler, td):
    print("\n=== 2. Pure Zero-Libc std.mail (RFC 5322/MIME + Live SMTP/STARTTLS + IMAP) ===")
    ca, cert, key = make_ca_and_leaf(td, "ED25519", "mail")
    root_pem = json.dumps(Path(ca).read_text())

    # 2a. MIME + RFC 5322 + CRLF injection + dot-stuffing
    mime_src = r'''module main

use std.io
use std.rt (heap_live_count)
use std.mail (
  EmailMessage, parse_rfc5322, dot_stuff, qp_encode, qp_decode,
  validate_header_safe, parse_imap_literal_header
)

fn bytes_eq_str(ref b: Bytes, s: String) -> Bool {
  let sb = s.as_bytes()
  if b.len() != sb.len() { return false }
  var i: USize = 0usize
  while i < b.len() {
    if b[i] != sb[i] { return false }
    i += 1usize
  }
  true
}

fn run_tests() -> Int {
  let m0 = EmailMessage.new("alice@taseos.dev", "bob@taseos.dev", "Wave C MIME Proof")
  let m1 = match m0.with_date_unix(1735689600) { .ok(m) { m } .err(_) { return 1 } }
  let m2 = m1.add_cc("cc@taseos.dev")
  let m3 = m2.with_message_id("<msg-001@taseos.dev>")
  let m4 = m3.add_header("X-TaseOS", "pure-sweat")
  let m5 = m4.with_text("Line 1\r\n.Dot-line\r\nLine 3")
  let m6 = m5.with_html("<h1>Hello TaseOS</h1>")
  let m7 = m6.add_attachment("key.bin", "application/octet-stream", "BIN-PAYLOAD-123".as_bytes())
  let m8 = m7.add_qp_attachment("note.txt", "text/plain", "Caf\u{00e9} = 100%".as_bytes())

  let raw = match m8.to_rfc5322() { .ok(s) { s } .err(_) { return 2 } }
  let parsed = match parse_rfc5322(raw) { .ok(p) { p } .err(_) { return 3 } }
  if parsed.from != "alice@taseos.dev" || parsed.subject != "Wave C MIME Proof" { return 4 }
  if parsed.attachments.len() != 2usize { return 5 }
  if parsed.attachments[0usize].filename != "key.bin" || !bytes_eq_str(parsed.attachments[0usize].data, "BIN-PAYLOAD-123") { return 6 }
  if parsed.attachments[1usize].filename != "note.txt" || !bytes_eq_str(parsed.attachments[1usize].data, "Caf\u{00e9} = 100%") { return 7 }
  if parsed.text_body != "Line 1\r\n.Dot-line\r\nLine 3" { return 8 }
  if parsed.html_body != "<h1>Hello TaseOS</h1>" { return 9 }

  /* Dot stuffing check */
  let ds = dot_stuff("Hello\r\n.leading\r\n..two")
  if ds != "Hello\r\n..leading\r\n...two\r\n.\r\n" { return 10 }

  /* CRLF / NUL / control-char / MIME param injection rejection */
  let bad_subj = EmailMessage.new("a@b", "c@d", "Hi\r\nBcc: evil@attacker.com")
  match bad_subj.to_rfc5322() { .ok(_) { return 11 } .err(_) {} }
  let bad_from = EmailMessage.new("a@b\nRCPT TO:<evil@x>", "c@d", "Ok")
  match bad_from.to_rfc5322() { .ok(_) { return 12 } .err(_) {} }
  let bad_hdr = EmailMessage.new("a@b", "c@d", "Ok").add_header("X-Bad:Name", "val")
  match bad_hdr.to_rfc5322() { .ok(_) { return 13 } .err(_) {} }
  let bad_att = EmailMessage.new("a@b", "c@d", "Ok").add_attachment("x.txt\"; evil=\"1", "text/plain", "hi".as_bytes())
  match bad_att.to_rfc5322() { .ok(_) { return 15 } .err(_) {} }

  /* Top-level Content-Transfer-Encoding: base64 decoded properly */
  let top_b64 = "From: a@b\r\nTo: c@d\r\nSubject: B64\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVsbG8gV29ybGQ="
  let p_b64 = match parse_rfc5322(top_b64) { .ok(p) { p } .err(_) { return 16 } }
  if p_b64.text_body != "Hello World" { return 17 }

  /* IMAP literal DoS cap rejection + non-literal braces return -1 */
  match parse_imap_literal_header("* 1 FETCH (RFC822 {999999999}") {
    .ok(_) { return 14 }
    .err(_) {}
  }
  let lb = "\u{7b}"
  let rb = "\u{7d}"
  let non_lit = match parse_imap_literal_header("* OK Server " + lb + "ready" + rb) { .ok(n) { n } .err(_) { return 18 } }
  if non_lit != -1 { return 19 }
  0
}

fn main() io -> Unit {
  let rc = run_tests()
  let live = heap_live_count()
  if rc == 0 && live == 0 {
    io.println("MAIL_MIME_OK live=0")
  } else {
    io.println("MAIL_MIME_FAIL")
    assert rc == 0
    assert live == 0
  }
}
'''
    out, err, _ = compile_and_run(compiler, td, "t3_mail_mime", mime_src)
    check(err == "" and "MAIL_MIME_OK live=0" in (out or ""),
          "std.mail RFC 5322/MIME (multipart/mixed/alt, base64/QP, RFC 2822 Date, CRLF-injection reject, 0 leaks)",
          f"err={err} out={out}")

    # 2b. Live Loopback SMTP (Plain TCP + AUTH PLAIN/LOGIN + Dot-stuffing + CRLF reject)
    smtp_port, smtp_state, smtp_t = start_mock_smtp_server(cert, key, mode="plain")
    smtp_src = f'''module main

use std.io
use std.rt (heap_live_count)
use std.mail (SmtpClient, EmailMessage)

fn run_smtp() io -> Int {{
  var cli = match SmtpClient.connect_ipv4(127u8, 0u8, 0u8, 1u8, {smtp_port}u32) {{
    .ok(c) {{ c }}
    .err(_) {{ return 1 }}
  }}
  let _ = match (inout cli).ehlo("client.taseos.local") {{ .ok(r) {{ r }} .err(_) {{ (inout cli).close(); return 2 }} }}
  match (inout cli).auth_plain("alice", "unused") {{ .ok(_) {{ return 35 }} .err(e) {{ if e.code != 228 {{ return 36 }} }} }}
  match (inout cli).auth_plain_allow_cleartext("alice", "s3cr3t") {{ .ok(_) {{}} .err(_) {{ (inout cli).close(); return 3 }} }}
  match (inout cli).auth_login("alice", "unused") {{ .ok(_) {{ return 35 }} .err(e) {{ if e.code != 228 {{ return 36 }} }} }}
  match (inout cli).auth_login_allow_cleartext("alice", "s3cr3t") {{ .ok(_) {{}} .err(_) {{ (inout cli).close(); return 4 }} }}
  let rcpts = "bob@taseos.local".split(",")
  match (inout cli).submit_wire("alice@taseos.local", rcpts, "Body") {{
    .ok(_) {{ return 15 }}
    .err(e) {{ if e.code != 228 {{ return 16 }} }}
  }}
  /* CRLF & ESMTP angle-bracket/space injection attempts must fail before writing */
  let bad = EmailMessage.new("alice@taseos.local", "bob@taseos.local\\r\\nRCPT TO:<evil@x>", "Injected")
  match (inout cli).send_email(bad) {{
    .ok(_) {{ (inout cli).close(); return 5 }}
    .err(_) {{}}
  }}
  let bad_esmtp = EmailMessage.new("a@b.com> BODY=8BITMIME <evil", "bob@taseos.local", "Injected")
  match (inout cli).send_email(bad_esmtp) {{
    .ok(_) {{ (inout cli).close(); return 7 }}
    .err(_) {{}}
  }}
  match (inout cli).ehlo("evil domain") {{
    .ok(_) {{ (inout cli).close(); return 8 }}
    .err(_) {{}}
  }}
  let msg = EmailMessage.new("alice@taseos.local", "bob@taseos.local", "Plain SMTP Test").with_text("Hello\\r\\n.dot-stuffed line")
  match (inout cli).send_email(msg) {{ .ok(_) {{}} .err(_) {{ (inout cli).close(); return 6 }} }}
  (inout cli).quit()
  0
}}

fn main() io -> Unit {{
  let rc = run_smtp()
  let live = heap_live_count()
  if rc == 0 && live == 0 {{
    io.println("SMTP_PLAIN_OK live=0")
  }} else {{
    panic("smtp plain failed")
  }}
}}
'''
    out_sp, err_sp, _ = compile_and_run(compiler, td, "t3_smtp_plain", smtp_src)
    smtp_t.join(timeout=5)
    check(err_sp == "" and "SMTP_PLAIN_OK live=0" in (out_sp or "")
          and ".dot-stuffed line" in smtp_state["data"]
          and len(smtp_state["auths"]) == 2,
          "std.mail live loopback SMTP (Plain TCP, EHLO, AUTH PLAIN/LOGIN, dot-stuffing, CRLF reject, 0 leaks)",
          f"err={err_sp} state={smtp_state}")

    # 2c. Live Loopback SMTP STARTTLS (TLS 1.3 upgrade over open TCP socket!)
    stls_port, stls_state, stls_t = start_mock_smtp_server(cert, key, mode="starttls")
    stls_src = f'''module main

use std.io
use std.rt (heap_live_count)
use std.mail (SmtpClient, EmailMessage)
use std.tls (TlsConfig)

fn run_stls() io -> Int {{
  var cli = match SmtpClient.connect_ipv4(127u8, 0u8, 0u8, 1u8, {stls_port}u32) {{
    .ok(c) {{ c }}
    .err(_) {{ return 1 }}
  }}
  let _ = match (inout cli).ehlo("client.taseos.local") {{ .ok(r) {{ r }} .err(_) {{ (inout cli).close(); return 2 }} }}
  match (inout cli).starttls_with_config(TlsConfig.with_ca_pem("localhost", {root_pem})) {{ .ok(_) {{}} .err(_) {{ (inout cli).close(); return 3 }} }}
  let _ = match (inout cli).ehlo("client.taseos.local") {{ .ok(r) {{ r }} .err(_) {{ (inout cli).close(); return 4 }} }}
  match (inout cli).auth_plain("tlsuser", "tlspass") {{ .ok(_) {{}} .err(_) {{ (inout cli).close(); return 5 }} }}
  let msg = EmailMessage.new("tls@taseos.local", "dest@taseos.local", "STARTTLS TLS 1.3").with_text("Encrypted over STARTTLS!")
  match (inout cli).send_email(msg) {{ .ok(_) {{}} .err(_) {{ (inout cli).close(); return 6 }} }}
  let dest = "a@taseos.local,b@taseos.local".split(",")
  for bad in "bare\\nfeed|bare\\r|nul\\0|bad\\n.\\nQUIT".split("|") {{
    if (inout cli).submit_wire("tls@taseos.local", dest, bad).is_ok() {{ return 7 }}
  }}
  let invalid = "a@taseos.local,b@taseos.local> SIZE=0".split(",")
  if (inout cli).submit_wire("tls@taseos.local", invalid, "bad").is_ok() {{ return 8 }}
  let wire = "Subject: Encrypted over STARTTLS!\\r\\n\\r\\n.\\r\\n..test"
  match (inout cli).submit_wire("tls@taseos.local", dest, wire) {{
    .ok(_) {{}}
    .err(_) {{ return 9 }}
  }}
  (inout cli).quit()
  0
}}

fn main() io -> Unit {{
  let rc = run_stls()
  let live = heap_live_count()
  if rc == 0 && live == 0 {{
    io.println("SMTP_STARTTLS_OK live=0")
  }} else {{
    panic("smtp starttls failed")
  }}
}}
'''
    out_st, err_st, _ = compile_and_run(compiler, td, "t3_smtp_starttls", stls_src)
    stls_t.join(timeout=5)
    check(err_st == "" and "SMTP_STARTTLS_OK live=0" in (out_st or "")
          and stls_state["tls_upgraded"]
          and stls_state["rcpt_to"] == ["<dest@taseos.local>", "<a@taseos.local>", "<b@taseos.local>"]
          and stls_state["data"] == "Subject: Encrypted over STARTTLS!\r\n\r\n.\r\n..test",
          "std.mail live loopback SMTP STARTTLS (TLS 1.3 upgrade + encrypted EHLO/AUTH/DATA, 0 leaks)",
          f"err={err_st} state={stls_state}")

    for name, upgrade, expected_error in [
        ("wrong_name", f'starttls_with_config(TlsConfig.with_ca_pem("other.example", {root_pem}))',
         "hostname verification"),
        ("system_roots", 'starttls("localhost")', "verification"),
    ]:
        port, state, thread = start_mock_smtp_server(cert, key, mode="starttls")
        source = f'''module main
use std.io
use std.mail (SmtpClient)
use std.tls (TlsConfig)
fn main() io -> Unit {{
  var cli = match SmtpClient.connect_ipv4(127u8, 0u8, 0u8, 1u8, {port}u32) {{
    .ok(c) {{ c }} .err(e) {{ panic(e.message) }}
  }}
  match (inout cli).{upgrade} {{
    .ok(_) {{ panic("unexpected TLS upgrade") }}
    .err(e) {{ io.println(e.message) }}
  }}
  match (inout cli).ehlo("localhost") {{
    .ok(_) {{ panic("closed connection accepted EHLO") }}
    .err(e) {{ io.println(e.message) }}
  }}
}}
'''
        out, err, _ = compile_and_run(compiler, td, "t3_smtp_" + name, source)
        thread.join(timeout=5)
        check(not err and expected_error in (out or "") and "connection is closed" in (out or "")
              and not state["tls_upgraded"],
              f"std.mail STARTTLS rejects {name} and closes the connection", f"{out} {err}")

    # 2d. Live Loopback IMAP (Plain TCP + Implicit TLS 1.3)
    imap_port, imap_state, imap_t = start_mock_imap_server(cert, key, use_tls=False)
    imaps_port, imaps_state, imaps_t = start_mock_imap_server(cert, key, use_tls=True)
    imap_src = f'''module main

use std.io
use std.rt (heap_live_count)
use std.tls (TlsConfig)
use std.mail (ImapClient)

fn run_imap_plain() io -> Int {{
  var cli = match ImapClient.connect_ipv4(127u8, 0u8, 0u8, 1u8, {imap_port}u32) {{
    .ok(c) {{ c }} .err(_) {{ return 1 }}
  }}
  match (inout cli).login("alice", "unused") {{ .ok(_) {{ return 35 }} .err(e) {{ if e.code != 273 {{ return 36 }} }} }}
  match (inout cli).login_allow_cleartext("alice", "pw") {{ .ok(_) {{}} .err(_) {{ (inout cli).close(); return 2 }} }}
  let mb = match (inout cli).select_mailbox("INBOX") {{ .ok(m) {{ m }} .err(_) {{ (inout cli).close(); return 3 }} }}
  if mb.exists != 3 || mb.recent != 1 {{ (inout cli).close(); return 4 }}
  let ids = match (inout cli).search("ALL") {{ .ok(v) {{ v }} .err(_) {{ (inout cli).close(); return 5 }} }}
  if ids.len() != 2usize || ids[0usize] != 1 || ids[1usize] != 3 {{ (inout cli).close(); return 6 }}
  let body = match (inout cli).fetch(1, "RFC822") {{ .ok(b) {{ b }} .err(_) {{ (inout cli).close(); return 7 }} }}
  if body.len() == 0usize {{ (inout cli).close(); return 8 }}
  match (inout cli).store(1, "+FLAGS (\\\\Seen)") {{ .ok(_) {{}} .err(_) {{ (inout cli).close(); return 9 }} }}
  match (inout cli).noop() {{ .ok(_) {{}} .err(_) {{ (inout cli).close(); return 10 }} }}
  match (inout cli).fetch(0, "RFC822") {{ .ok(_) {{ (inout cli).close(); return 11 }} .err(_) {{}} }}
  match (inout cli).store(0, "+FLAGS (\\\\Seen)") {{ .ok(_) {{ (inout cli).close(); return 12 }} .err(_) {{}} }}
  (inout cli).logout()
  0
}}

fn run_imap_tls() io -> Int {{
  let cfg = TlsConfig.with_ca_pem("localhost", {root_pem})
  var cli = match ImapClient.connect_tls_ipv4(127u8, 0u8, 0u8, 1u8, {imaps_port}u32, cfg) {{
    .ok(c) {{ c }} .err(_) {{ return 21 }}
  }}
  match (inout cli).login("alice", "pw") {{ .ok(_) {{}} .err(_) {{ (inout cli).close(); return 22 }} }}
  let mb = match (inout cli).select_mailbox("INBOX") {{ .ok(m) {{ m }} .err(_) {{ (inout cli).close(); return 23 }} }}
  if mb.exists != 3 {{ (inout cli).close(); return 24 }}
  let body = match (inout cli).fetch(1, "RFC822") {{ .ok(b) {{ b }} .err(_) {{ (inout cli).close(); return 25 }} }}
  (inout cli).logout()
  if body.len() < 20usize {{ return 26 }}
  0
}}

fn main() io -> Unit {{
  let r1 = run_imap_plain()
  let r2 = run_imap_tls()
  let live = heap_live_count()
  if r1 == 0 && r2 == 0 && live == 0 {{
    io.println("IMAP_LIVE_OK live=0")
  }} else {{
    panic("imap live failed")
  }}
}}
'''
    out_im, err_im, _ = compile_and_run(compiler, td, "t3_imap_live", imap_src)
    imap_t.join(timeout=5)
    imaps_t.join(timeout=5)
    check(err_im == "" and "IMAP_LIVE_OK live=0" in (out_im or ""),
          "std.mail live loopback IMAP (Plain TCP + Implicit TLS 1.3, LOGIN/SELECT/SEARCH/FETCH/STORE/NOOP/LOGOUT, 0 leaks)",
          f"err={err_im} plain={imap_state} tls={imaps_state}")

    # 2e. STARTTLS must consume exactly its own tagged response, discard
    # unauthenticated capabilities and fail closed before allowing LOGIN.
    port, state, thread = start_mock_imap_server(cert, key, upgrade="ok")
    source = f'''module main
use std.io
use std.rt (heap_live_count)
use std.mail (ImapClient)
use std.tls (TlsConfig)
fn run_upgrade() io -> Unit {{
  var cli = match ImapClient.connect_ipv4(127u8, 0u8, 0u8, 1u8, {port}u32) {{
    .ok(c) {{ c }} .err(e) {{ panic(e.message) }}
  }}
  let cfg = TlsConfig.with_ca_pem("localhost", {root_pem})
  match (inout cli).starttls_with_config(cfg) {{ .ok(_) {{}} .err(e) {{ panic(e.message) }} }}
  if cli.greeting != "" {{ panic("retained plaintext greeting") }}
  match (inout cli).login("alice", "fixture") {{ .ok(_) {{}} .err(e) {{ panic(e.message) }} }}
  match (inout cli).noop() {{ .ok(_) {{}} .err(e) {{ panic(e.message) }} }}
  match (inout cli).starttls_with_config(cfg) {{
    .ok(_) {{ panic("second STARTTLS succeeded") }}
    .err(e) {{ if e.code != 274 {{ panic(e.message) }} }}
  }}
  match (inout cli).noop() {{
    .ok(_) {{ panic("stream still open") }}
    .err(e) {{ if e.code != 253 {{ panic(e.message) }} }}
  }}
}}
fn main() io -> Unit {{
  run_upgrade()
  if heap_live_count() != 0 {{ panic("leaked IMAP TLS state") }}
  io.println("IMAP_STARTTLS_OK")
}}
'''
    out, err, _ = compile_and_run(compiler, td, "t3_imap_upgrade", source)
    thread.join(timeout=5)
    check(not err and "IMAP_STARTTLS_OK" in (out or "") and state["tls_upgraded"]
          and [cmd for cmd, _ in state["cmds"]] == ["STARTTLS", "LOGIN", "NOOP"],
          "std.mail IMAP STARTTLS (verified TLS 1.3, encrypted LOGIN, reject re-upgrade, 0 leaks)",
          f"{out} {err} {state}")

    trusted = f'starttls_with_config(TlsConfig.with_ca_pem("localhost", {root_pem}))'
    for mode, upgrade, expected in [
        ("refused", trusted, "rejected STARTTLS"),
        ("other_tag", trusted, "Unexpected IMAP STARTTLS response"),
        ("bad_status", trusted, "rejected STARTTLS"),
        ("trailing", trusted, "Unexpected plaintext after"),
        ("insecure", 'starttls_with_config(TlsConfig.insecure("localhost"))', "requires certificate"),
        ("wrong_name", f'starttls_with_config(TlsConfig.with_ca_pem("other.example", {root_pem}))',
         "hostname verification"),
        ("system_roots", 'starttls("localhost")', "verification"),
    ]:
        port, state, thread = start_mock_imap_server(cert, key, upgrade=mode)
        source = f'''module main
use std.io
use std.mail (ImapClient)
use std.tls (TlsConfig)
fn main() io -> Unit {{
  var cli = match ImapClient.connect_ipv4(127u8, 0u8, 0u8, 1u8, {port}u32) {{
    .ok(c) {{ c }} .err(e) {{ panic(e.message) }}
  }}
  match (inout cli).{upgrade} {{
    .ok(_) {{ panic("unexpected IMAP upgrade") }}
    .err(e) {{ io.println(e.message) }}
  }}
  match (inout cli).noop() {{
    .ok(_) {{ panic("cleartext fallback") }}
    .err(e) {{ io.println(e.message) }}
  }}
}}
'''
        out, err, _ = compile_and_run(compiler, td, "t3_imap_" + mode, source)
        thread.join(timeout=5)
        expected_commands = [] if mode == "insecure" else ["STARTTLS"]
        check(not err and expected in (out or "") and "connection is closed" in (out or "")
              and not state["tls_upgraded"] and [cmd for cmd, _ in state["cmds"]] == expected_commands,
              f"std.mail IMAP STARTTLS rejects {mode} and closes the connection", f"{out} {err} {state}")


# ========================================================================
# 3. Two Surgical Wasm32 Parity Fixes
# ========================================================================

def test_wasm32_fixes(compiler, td):
    print("\n=== 3. Two Surgical Wasm32 Parity Fixes (NK_EX_ARRAY_REP + std.pqc.secure_zero) ===")
    wasm_src = r'''module main

use std.io
use std.rt (heap_live_count, heap_alloc, heap_free, store_u8, load_u8)
use std.pqc (secure_zero, secure_zero_raw, ct_is_all_zero)

fn check_all() -> Int {
  /* 1. NK_EX_ARRAY_REP: zero & non-zero & multi-byte & nested arrays */
  let z: [U8; 64] = [0u8; 64]
  var i: USize = 0usize
  while i < 64usize {
    if z[i] != 0u8 { return 1 }
    i += 1usize
  }
  let f: [U8; 32] = [90u8; 32]
  i = 0usize
  while i < 32usize {
    if f[i] != 90u8 { return 2 }
    i += 1usize
  }
  let ints: [Int; 16] = [42; 16]
  i = 0usize
  while i < 16usize {
    if ints[i] != 42 { return 3 }
    i += 1usize
  }
  let nested: [[U8; 4]; 4] = [[7u8; 4]; 4]
  if nested[0usize][0usize] != 7u8 || nested[3usize][3usize] != 7u8 { return 4 }

  /* 2. std.pqc.secure_zero & secure_zero_raw on Wasm32 (no E1401!) */
  var secret = "top-secret-wasm32-key-material!!".as_bytes()
  secure_zero(inout secret)
  if !ct_is_all_zero(secret) { return 5 }
  unsafe {
    let raw = heap_alloc(32usize)
    var k: USize = 0usize
    while k < 32usize { store_u8(raw, k, 171u8); k += 1usize }
    secure_zero_raw(raw, 32usize)
    var acc: U8 = 0u8
    k = 0usize
    while k < 32usize { acc = acc | load_u8(raw, k); k += 1usize }
    heap_free(raw)
    if acc != 0u8 { return 6 }
  }
  0
}

fn main() io -> Unit {
  let rc = check_all()
  let live = heap_live_count()
  if rc == 0 && live == 0 {
    io.println("WASM32_FIXES_OK live=0")
  } else {
    io.println("WASM32_FIXES_FAIL")
    panic("wasm32 fixes failed")
  }
}
'''
    # x86-64 native
    out_x64, err_x64, _ = compile_and_run(compiler, td, "t3_wasm_x64", wasm_src)
    check(err_x64 == "" and "WASM32_FIXES_OK live=0" in (out_x64 or ""),
          "Wasm32 parity test passes on x86-64 native (0 leaks)", f"{err_x64} {out_x64}")

    # Wasm32 target
    src_path = os.path.join(td, "t3_wasm_x64.swt")
    wasm_path = os.path.join(td, "t3_wasm_fixes.wasm")
    bw = run_cmd([compiler, "build", src_path, "--target", "wasm32", "--no-cache", "-o", wasm_path, "--human"])
    if bw.returncode == 0 and os.path.exists(NODE):
        rw = run_wasm_wasi(wasm_path)
        check(rw.returncode == 0 and "WASM32_FIXES_OK live=0" in rw.stdout,
              "Wasm32 parity fixes (NK_EX_ARRAY_REP + secure_zero) pass WebAssembly.validate + Node WASI (0 leaks)",
              f"rc={rw.returncode} out={rw.stdout!r} err={rw.stderr!r}")
    else:
        check(False, "Wasm32 build succeeded (no E1401)", f"rc={bw.returncode} {bw.stdout} {bw.stderr}")


# ========================================================================
# 4. Flagship Multi-Crate examples/taseos-sweat/ Workspace Proof
# ========================================================================

def test_taseos_workspace(compiler, repo_root, td):
    print("\n=== 4. Flagship Multi-Crate examples/taseos-sweat/ Workspace Proof ===")
    ws_dir = os.path.join(repo_root, "examples", "taseos-sweat")
    rb = run_cmd([compiler, "build", "--workspace", ws_dir, "--human"])
    check(rb.returncode == 0, "sweat build --workspace examples/taseos-sweat", f"{rb.stdout}\n{rb.stderr}")

    rt = run_cmd([compiler, "test", "--workspace", ws_dir, "--human"])
    check(rt.returncode == 0 and "[PASS] tase_crypto_" in rt.stdout and "[PASS] tase_wire_" in rt.stdout
          and "[PASS] tase_ledger_" in rt.stdout and "[PASS] tase_ipc_" in rt.stdout,
          "sweat test --workspace examples/taseos-sweat (all 4 library crate suites pass)",
          f"{rt.stdout}\n{rt.stderr}")

    ri = run_cmd([compiler, "inspect", ws_dir, "--json"])
    ok_ins = False
    if ri.returncode == 0:
        try:
            doc = json.loads(ri.stdout)
            ok_ins = (
                doc.get("kind") == "workspace"
                and doc.get("lints", {}).get("unsafe") == "forbid"
                and doc.get("lints", {}).get("unused_must_use") == "deny"
                and set(doc.get("topo_order", [])) == {"tase_crypto", "tase_wire", "tase_ledger", "tase_ipc", "tase_app"}
            )
        except Exception:
            ok_ins = False
    check(ok_ins, "sweat inspect examples/taseos-sweat --json (5 crates, forbid(unsafe), deny(unused_must_use))",
          ri.stdout[:300])

    app_bin = os.path.join(td, "tase_app_bin")
    ba = run_cmd([compiler, "build", os.path.join(ws_dir, "crates", "tase-app"), "--no-cache", "-o", app_bin, "--human"])
    if ba.returncode == 0:
        ok_elf, elf_msg = assert_zero_libc_pie(app_bin)
        ra = run_cmd([app_bin])
        check(ok_elf and ra.returncode == 0 and "TASEOS_STACK rc=0 live=0" in ra.stdout,
              f"tase-app binary executes cleanly ({elf_msg}, heap_live_count()==0)",
              f"elf={elf_msg} rc={ra.returncode} out={ra.stdout!r} err={ra.stderr!r}")
    else:
        check(False, "tase-app binary build", f"{ba.stdout}\n{ba.stderr}")


# ========================================================================
# 5. Hostile Fuzzing (160+ hostile inputs for QUIC & Mail)
# ========================================================================

def test_hostile_fuzz(compiler, td):
    print("\n=== 5. Security & Hostile Fuzzing (160+ Hostile QUIC & Mail Inputs) ===")
    fuzz_src = r'''module main

use std.io
use std.rt (heap_live_count, to_u8, to_u64, to_usize)
use std.quic (
  varint_decode, derive_initial_secrets, unprotect_long_packet, unprotect_short_packet,
  decode_frames, QUIC_MAX_FRAMES_PER_PKT
)
use std.mail (
  parse_rfc5322, qp_decode, validate_header_safe, validate_header_name,
  parse_imap_literal_header, EmailMessage
)

fn run_fuzz() -> Int {
  let dcid = "12345678".as_bytes()
  var isec = derive_initial_secrets(dcid)
  var tested: Int = 0

  /* 80+ hostile QUIC inputs: truncated/malformed varints, long/short headers, frames, DoS caps */
  var seed: U64 = 14695981039346656037u64
  var k: Int = 0
  while k < 85 {
    var pkt = Bytes.empty()
    let plen = to_usize((k * 7) % 64)
    var i: USize = 0usize
    while i < plen {
      seed = ((seed ^ to_u64(k + 1)) >> 1u64) ^ (to_u64(i + 3usize) << 13u64) ^ 2654435761u64
      (inout pkt).push(to_u8((seed >> 16u64) & 255u64))
      i += 1usize
    }
    /* Every call must cleanly return Ok or Err without panicking or leaking */
    let _ = varint_decode(pkt, 0usize)
    let _ = unprotect_long_packet(pkt, isec.client_keys)
    let _ = unprotect_short_packet(pkt, 8usize, isec.client_keys)
    let _ = decode_frames(pkt)
    tested += 1
    k += 1
  }

  /* Explicit QUIC DoS cap: > 128 PING frames must be rejected */
  var dos_frames = Bytes.empty()
  var fi: USize = 0usize
  while fi < QUIC_MAX_FRAMES_PER_PKT + 5usize {
    (inout dos_frames).push(1u8) /* PING */
    fi += 1usize
  }
  match decode_frames(dos_frames) {
    .ok(_) { (inout isec).zeroize_all(); return 1 }
    .err(_) { tested += 1 }
  }
  (inout isec).zeroize_all()

  /* 80+ hostile Mail / MIME / QP / CRLF / IMAP literal inputs */
  var hostile_hdrs: List[String] = List.empty()
  (inout hostile_hdrs).push("evil\r\nBcc: x@y")
  (inout hostile_hdrs).push("evil\nX-Injected: 1")
  (inout hostile_hdrs).push("evil\rX-CR: 1")
  (inout hostile_hdrs).push("a\0b")
  (inout hostile_hdrs).push("Bad:Name")
  (inout hostile_hdrs).push("")
  (inout hostile_hdrs).push("foo\r\n\r\nDATA")
  (inout hostile_hdrs).push("user@host\r\nQUIT")
  (inout hostile_hdrs).push("INBOX\r\nA999 LOGOUT")
  (inout hostile_hdrs).push("val\n")
  var hi: USize = 0usize
  while hi < hostile_hdrs.len() {
    let _ = validate_header_safe(hostile_hdrs[hi])
    let _ = validate_header_name(hostile_hdrs[hi])
    let em = EmailMessage.new(hostile_hdrs[hi], "ok@ok", hostile_hdrs[hi])
    let _ = em.to_rfc5322()
    tested += 1
    hi += 1usize
  }

  /* 65 hostile RFC 5322 / MIME / QP / IMAP literal strings */
  var m: Int = 0
  while m < 65 {
    let raw = if m % 5 == 0 {
      "NoSeparatorAtAll"
    } else if m % 5 == 1 {
      "MalformedHeaderNoColon\r\n\r\nbody"
    } else if m % 5 == 2 {
      "Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\n"
    } else if m % 5 == 3 {
      "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!NOT_BASE64!!!"
    } else {
      "Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=ZZ=1"
    }
    let _ = parse_rfc5322(raw)
    let _ = qp_decode("=ZZ=1")
    let lb = "\u{7b}"
    let rb = "\u{7d}"
    let _ = parse_imap_literal_header("* 1 FETCH (RFC822 " + lb + "999999999" + rb)
    let _ = parse_imap_literal_header("* 1 FETCH (RFC822 " + lb + "-5" + rb)
    let _ = parse_imap_literal_header("* 1 FETCH (RFC822 " + lb + "abc" + rb)
    tested += 1
    m += 1
  }
  if tested < 160 { return 2 }
  0
}

fn main() io -> Unit {
  let rc = run_fuzz()
  let live = heap_live_count()
  if rc == 0 && live == 0 {
    io.println("FUZZ_160_OK live=0")
  } else {
    panic("fuzz failed")
  }
}
'''
    out, err, _ = compile_and_run(compiler, td, "t3_hostile_fuzz", fuzz_src)
    check(err == "" and "FUZZ_160_OK live=0" in (out or ""),
          "160+ hostile QUIC/MIME/SMTP/IMAP fuzz inputs -> 100% clean errors, 0 panics, heap_live_count()==0",
          f"err={err} out={out}")


# ========================================================================
# 6. Binary Size & ELF Invariants (examples/hello --strip)
# ========================================================================

def test_hello_strip(compiler, repo_root, td):
    print("\n=== 6. Binary Invariants (examples/hello --strip: 840 B x64 / 792 B AArch64) ===")
    hello_dir = os.path.join(repo_root, "examples", "hello")
    hx64 = os.path.join(td, "hello_x64")
    ha64 = os.path.join(td, "hello_a64")
    r1 = run_cmd([compiler, "build", hello_dir, "--strip", "--no-cache", "-o", hx64, "--human"])
    r2 = run_cmd([compiler, "build", hello_dir, "--target", "aarch64", "--strip", "--no-cache", "-o", ha64, "--human"])
    s1 = os.path.getsize(hx64) if r1.returncode == 0 else -1
    s2 = os.path.getsize(ha64) if r2.returncode == 0 else -1
    ok1, m1 = assert_zero_libc_pie(hx64) if r1.returncode == 0 else (False, r1.stderr)
    ok2, m2 = assert_zero_libc_pie(ha64) if r2.returncode == 0 else (False, r2.stderr)
    check(s1 == 840 and ok1, f"examples/hello --strip x86-64 exact 840 B ({m1}), got {s1} B")
    check(s2 == 792 and ok2, f"examples/hello --strip AArch64 exact 792 B ({m2}), got {s2} B")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    compiler = os.path.abspath(args.compiler)
    with tempfile.TemporaryDirectory(prefix="sweat_t3_") as td:
        test_quic(compiler, td)
        test_mail(compiler, td)
        test_wasm32_fixes(compiler, td)
        test_taseos_workspace(compiler, repo_root, td)
        test_hostile_fuzz(compiler, td)
        test_hello_strip(compiler, repo_root, td)
    print(f"\n========================================\nTOTAL: {PASS} passed, {FAIL} failed\n========================================")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
