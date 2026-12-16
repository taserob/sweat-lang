"""Local HTTP download checks. Run from the repository root with optional --bench."""
import argparse
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import select
import shutil
import socket
import ssl
import statistics
import struct
import subprocess
import tempfile
import threading
import time

SCURL, SGET = [str(Path("build", name).resolve()) for name in ("scurl", "sget")]
DATA = bytes(range(256)) * 4096
GATE = threading.Event()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _handle_echo(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        payload = json.dumps({
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body.decode("utf-8", "replace"),
        }, sort_keys=True).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_POST(self):
        self.close_connection = True
        if self.path == "/post303":
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            self.send_response(303)
            self.send_header("Location", "/echo")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/echo":
            self._handle_echo()
            return
        self.send_error(404)

    def do_PUT(self):
        self.close_connection = True
        if self.path == "/echo":
            self._handle_echo()
            return
        self.send_error(404)

    def do_DELETE(self):
        self.close_connection = True
        if self.path == "/echo":
            self._handle_echo()
            return
        self.send_error(404)

    def do_HEAD(self):
        self.close_connection = True
        if self.path == "/data":
            self.send_response(200)
            self.send_header("Content-Length", str(len(DATA)))
            self.end_headers()
            return
        self.send_error(404)

    def do_GET(self):
        self.close_connection = True
        if self.path == "/echo":
            self._handle_echo()
            return
        if self.path == "/stall":
            time.sleep(1.5)
            return
        if self.path == "/stream":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
            GATE.wait(3)
            self.wfile.write(b"b")
            return
        if self.path == "/chunk":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                             b"3;ext=x\r\na\0b\r\n1\r\nc\r\n0\r\nExample: trailer\r\n\r\n")
            return
        if self.path == "/short":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx")
            return
        if self.path == "/eof":
            self.wfile.write(b"HTTP/1.0 200 OK\r\n\r\nhello")
            return
        if self.path in ("/loop", "/redirect", "/dir/link"):
            self.send_response(302)
            self.send_header("Location", {"/loop": "/loop", "/redirect": "/data", "/dir/link": "../data"}[self.path])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/missing":
            self.send_error(404)
            return
        if self.path not in ("/data", "/large", "/ignore", "/wrong", "/size"):
            self.send_error(400)
            return
        repeat = 32 if self.path == "/large" else 1
        start = 0
        if "Range" in self.headers and self.path != "/ignore":
            start = int(self.headers["Range"].removeprefix("bytes=").removesuffix("-"))
            self.send_response(206)
            first = start + (self.path == "/wrong")
            total = len(DATA) + (self.path == "/size")
            self.send_header("Content-Range", f"bytes {first}-{total-1}/{total}")
        else:
            self.send_response(200)
        self.send_header("Content-Length", str(repeat * len(DATA) - start))
        self.end_headers()
        try:
            for _ in range(repeat):
                self.wfile.write(DATA[start:])
        except (BrokenPipeError, ConnectionResetError):
            pass


def checks(origin, cwd, bench):
    def run(*cmd, success=True, capture=True):
        result = subprocess.run(cmd, cwd=cwd, timeout=8, stderr=subprocess.PIPE,
                                stdout=subprocess.PIPE if capture else subprocess.DEVNULL)
        assert (result.returncode == 0) == success, (cmd, result.returncode, result.stderr)
        return result.stdout

    curl = ["curl", "-q", "--noproxy", "*", "-sS"]
    clients = [curl + ["-L"], [SCURL, "-L"], [SGET, "-O", "-"]]
    if shutil.which("wget"):
        clients.append(["wget", "--no-proxy", "-q", "-O", "-"])
    for tool in (SCURL, SGET):
        assert b"Usage" in run(tool, "--help")
        assert b"0.1.0" in run(tool, "--version")
    for path, wanted in [("/chunk", b"a\0bc"), ("/eof", b"hello"), ("/data", DATA),
                         ("/redirect", DATA), ("/dir/link", DATA)]:
        for client in clients:
            assert run(*client, origin + path) == wanted, (client, path)
    for client in (curl, [SCURL]):
        assert run(*client, origin + "/redirect") == b""
        run(*client, "-L", "--max-redirs", "2", origin + "/loop", success=False)
        run(*client, "-f", origin + "/missing", success=False)
        assert run(*client, origin + "/short", success=False) == b"x"
        run(*client, "-m", "1", origin + "/stall", success=False)
    run(SGET, "-T", "1", origin + "/stall", success=False)
    run(SGET, origin + "/missing", success=False)
    file = cwd / "data"
    run(SGET, origin + "/data")
    assert file.read_bytes() == DATA
    run(SGET, origin + "/data", success=False)
    for client in [curl + ["-C", "-", "-o", file], [SCURL, "-C", "-", "-o", file], [SGET, "-c", "-O", file]]:
        file.write_bytes(DATA[:333])
        run(*client, origin + "/data")
        assert file.read_bytes() == DATA
        file.write_bytes(b"prefix")
        run(*client, origin + "/ignore", success=False)
        assert file.read_bytes() == b"prefix"
    for path in ("/wrong", "/size"):
        run(SGET, "-c", "-O", file, origin + path, success=False)
        assert file.read_bytes() == b"prefix"
    for client in clients[1:3]:
        GATE.clear()
        with subprocess.Popen([*client, origin + "/stream"], stdout=subprocess.PIPE) as p:
            try:
                assert select.select([p.stdout], [], [], 2)[0]
                assert os.read(p.stdout.fileno(), 1) == b"a"
            finally:
                GATE.set()
            assert p.communicate(timeout=3)[0] == b"b" and p.returncode == 0
    for client in clients:
        # Pause between reads to exercise pipe backpressure and sample peak RSS.
        with subprocess.Popen([*client, origin + "/large"], stdout=subprocess.PIPE) as p:
            for i in range(32):
                assert p.stdout.read(len(DATA)) == DATA
                if i == 30 and bench:
                    status = Path(f"/proc/{p.pid}/status").read_text()
                    print(Path(client[0]).name, next(line for line in status.splitlines() if line.startswith("VmHWM")))
                time.sleep(0.001)
            assert not p.stdout.read(1) and p.wait(timeout=3) == 0
    print("download checks passed", [c[0] for c in clients])
    # Method, headers, and body checks.
    echo = json.loads(run(SCURL, "-H", "X-Token: sweat42", "-H", "User-Agent: sweat-test", origin + "/echo"))
    assert echo["method"] == "GET" and echo["headers"]["x-token"] == "sweat42" and echo["headers"]["user-agent"] == "sweat-test"
    echo = json.loads(run(SCURL, "-d", "a=1&b=2", origin + "/echo"))
    assert echo["method"] == "POST" and echo["body"] == "a=1&b=2" and echo["headers"]["content-type"] == "application/x-www-form-urlencoded"
    echo = json.loads(run(SCURL, "-X", "PUT", "-H", "Content-Type: application/json", "-d", '{"ok":true}', origin + "/echo"))
    assert echo["method"] == "PUT" and echo["body"] == '{"ok":true}' and echo["headers"]["content-type"] == "application/json"
    echo = json.loads(run(SCURL, "-X", "DELETE", origin + "/echo"))
    assert echo["method"] == "DELETE"
    assert run(SCURL, "-X", "HEAD", origin + "/data") == b""
    echo = json.loads(run(SCURL, "-L", "-d", "x=1", origin + "/post303"))
    assert echo["method"] == "GET" and echo["body"] == ""
    run(SCURL, "-6", origin + "/data", success=False)
    print("http methods/headers/body checks passed")
    if bench:
        for client in clients:
            for path in ("/eof", "/large"):
                samples = []
                for _ in range(7):
                    start = time.perf_counter()
                    run(*client, origin + path, capture=False)
                    samples.append((time.perf_counter() - start) * 1000)
                print(Path(client[0]).name, path, f"{statistics.median(samples):.3f} ms")


class TLSHTTPServer(ThreadingHTTPServer):
    def shutdown_request(self, request):
        try:
            if isinstance(request, ssl.SSLSocket):
                request.unwrap()
        except OSError:
            pass
        super().shutdown_request(request)


class IPv6HTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


class TLSIPv6HTTPServer(TLSHTTPServer):
    address_family = socket.AF_INET6


def make_test_certs(tmp: Path):
    ca_key = tmp / "ca.key"
    ca_crt = tmp / "ca.pem"
    srv_key = tmp / "srv.key"
    srv_csr = tmp / "srv.csr"
    srv_crt = tmp / "srv.pem"
    ext = tmp / "ext.cnf"
    ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n"
    )
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "1",
         "-subj", "/CN=SweatTestCA"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-keyout", str(srv_key), "-out", str(srv_csr),
         "-subj", "/CN=localhost"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
         "-CAcreateserial", "-out", str(srv_crt), "-days", "1", "-extfile", str(ext)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return ca_crt, srv_crt, srv_key


def extra_tls_and_ipv6_checks(tmp: Path):
    def run(*cmd, success=True):
        result = subprocess.run(cmd, cwd=tmp, timeout=10, stderr=subprocess.PIPE, stdout=subprocess.PIPE)
        assert (result.returncode == 0) == success, (cmd, result.returncode, result.stderr)
        return result.stdout

    # 1. Local IPv6 HTTP server check (if IPv6 loopback is available).
    ipv6_ok = False
    try:
        v6_srv = IPv6HTTPServer(("::1", 0), Handler)
        ipv6_ok = True
    except OSError:
        v6_srv = None
    if v6_srv is not None:
        threading.Thread(target=v6_srv.serve_forever, daemon=True).start()
        try:
            v6_origin = f"http://[::1]:{v6_srv.server_port}"
            assert run(SCURL, "-6", v6_origin + "/data") == DATA
            assert run(SCURL, v6_origin + "/data") == DATA
            assert run(SGET, "-6", "-O", "-", v6_origin + "/data") == DATA
            run(SCURL, "-4", v6_origin + "/data", success=False)
            print("ipv6 http checks passed")
        finally:
            v6_srv.shutdown()
            v6_srv.server_close()

    # 2. Local TLS 1.3 HTTPS server checks (IPv4 + IPv6).
    if shutil.which("openssl"):
        ca_crt, srv_crt, srv_key = make_test_certs(tmp)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
        with TLSHTTPServer(("127.0.0.1", 0), Handler) as tls_srv:
            tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True)
            threading.Thread(target=tls_srv.serve_forever, daemon=True).start()
            try:
                https_origin = f"https://127.0.0.1:{tls_srv.server_port}"
                # Untrusted cert must be rejected by default.
                run(SCURL, https_origin + "/data", success=False)
                run(SGET, "-O", "-", https_origin + "/data", success=False)
                # Verified with --cacert / --ca-certificate.
                assert run(SCURL, "--cacert", str(ca_crt), https_origin + "/data") == DATA
                assert run(SCURL, "--cacert", str(ca_crt), "-L", https_origin + "/redirect") == DATA
                assert run(SCURL, "--cacert", str(ca_crt), "-L", https_origin + "/dir/link") == DATA
                assert run(SGET, "--ca-certificate", str(ca_crt), "-O", "-", https_origin + "/data") == DATA
                # Insecure opt-in flags.
                assert run(SCURL, "-k", https_origin + "/chunk") == b"a\0bc"
                assert run(SGET, "--no-check-certificate", "-O", "-", https_origin + "/eof") == b"hello"
                # HTTPS POST + custom header + timeout.
                echo = json.loads(run(SCURL, "--cacert", str(ca_crt), "-H", "X-Tls: yes", "-d", "hello=tls", https_origin + "/echo"))
                assert echo["method"] == "POST" and echo["body"] == "hello=tls" and echo["headers"]["x-tls"] == "yes"
                run(SCURL, "--cacert", str(ca_crt), "-m", "1", https_origin + "/stall", success=False)
                print("https tls 1.3 checks passed")
            finally:
                tls_srv.shutdown()
        if ipv6_ok:
            with TLSIPv6HTTPServer(("::1", 0), Handler) as tls6_srv:
                tls6_srv.socket = ctx.wrap_socket(tls6_srv.socket, server_side=True)
                threading.Thread(target=tls6_srv.serve_forever, daemon=True).start()
                try:
                    https6 = f"https://[::1]:{tls6_srv.server_port}"
                    assert run(SCURL, "-6", "--cacert", str(ca_crt), https6 + "/data") == DATA
                    assert run(SGET, "-6", "--ca-certificate", str(ca_crt), "-O", "-", https6 + "/data") == DATA
                    print("https ipv6 tls 1.3 checks passed")
                finally:
                    tls6_srv.shutdown()


def extra_gzip_keepalive_and_h2_checks(tmp: Path):
    def run(*cmd, success=True):
        result = subprocess.run(cmd, cwd=tmp, timeout=10, stderr=subprocess.PIPE, stdout=subprocess.PIPE)
        assert (result.returncode == 0) == success, (cmd, result.returncode, result.stderr)
        return result.stdout

    # 1. Keep-alive single-TCP-connection reuse across 3-hop redirects + --compressed gzip + -I/-i/-fsSL.
    gz_plain = (b"sweat-gzip-streaming-line-" + bytes(range(65, 91)) + b"\n") * 4096
    gz_body = gzip.compress(gz_plain)
    accepts = [0]

    class KeepAliveHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *args): pass
        def do_HEAD(self):
            self.send_response(200)
            self.send_header("X-Probe", "ok")
            self.send_header("Content-Length", str(len(DATA)))
            self.end_headers()
        def do_GET(self):
            if self.path == "/hop1":
                self.send_response(302)
                self.send_header("Location", "/hop2")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path == "/hop2":
                self.send_response(302)
                self.send_header("Location", "/hop3")
                self.send_header("Content-Length", "4")
                self.end_headers()
                self.wfile.write(b"skip")
            elif self.path == "/hop3":
                self.send_response(200)
                self.send_header("Content-Length", str(len(DATA)))
                self.end_headers()
                self.wfile.write(DATA)
            elif self.path == "/gz":
                ae = self.headers.get("Accept-Encoding", "")
                if "gzip" in ae:
                    self.send_response(200)
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(gz_body)))
                    self.end_headers()
                    self.wfile.write(gz_body)
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(gz_plain)))
                    self.end_headers()
                    self.wfile.write(gz_plain)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

    class CountingHTTPServer(ThreadingHTTPServer):
        def get_request(self):
            accepts[0] += 1
            return super().get_request()

    with CountingHTTPServer(("127.0.0.1", 0), KeepAliveHandler) as ka_srv:
        threading.Thread(target=ka_srv.serve_forever, daemon=True).start()
        try:
            ka = f"http://127.0.0.1:{ka_srv.server_port}"
            accepts[0] = 0
            assert run(SCURL, "-fsSL", ka + "/hop1") == DATA
            assert accepts[0] == 1, f"expected 1 reused TCP connection, got {accepts[0]}"
            assert run(SCURL, "--compressed", ka + "/gz") == gz_plain
            assert run(SGET, "--compressed", "-O", "-", ka + "/gz") == gz_plain
            head_out = run(SCURL, "-I", ka + "/hop3")
            assert b"HTTP/1.1 200\r\n" in head_out and b"x-probe: ok\r\n" in head_out
            assert DATA not in head_out
            inc_out = run(SCURL, "-i", ka + "/hop3")
            assert inc_out.endswith(DATA) and b"HTTP/1.1 200\r\n" in inc_out
            run(SCURL, "-fsSL", ka + "/missing", success=False)
            print("keep-alive & --compressed checks passed")
        finally:
            ka_srv.shutdown()

    # 2. Minimal RFC 9113 HTTP/2 test server (both h2c prior-knowledge and TLS ALPN h2).
    def h2_frame(ftype, flags, sid, payload):
        ln = len(payload)
        return bytes([(ln >> 16) & 255, (ln >> 8) & 255, ln & 255, ftype, flags]) + struct.pack(">I", sid & 0x7fffffff) + payload

    def h2_lit(name: bytes, val: bytes):
        assert len(name) < 127 and len(val) < 127
        return bytes([0x00, len(name)]) + name + bytes([len(val)]) + val

    def recv_exact(conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    h2_streams_seen = []

    def serve_h2_conn(conn):
        try:
            preface = recv_exact(conn, 24)
            if preface != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
                return
            conn.sendall(h2_frame(0x4, 0x0, 0, b""))  # empty server SETTINGS
            conn.sendall(h2_frame(0x6, 0x0, 0, b"12345678"))  # server PING
            while True:
                hdr = recv_exact(conn, 9)
                if hdr is None:
                    break
                ln = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
                ftype, fflags = hdr[3], hdr[4]
                sid = struct.unpack(">I", hdr[5:9])[0] & 0x7fffffff
                payload = recv_exact(conn, ln) if ln else b""
                if payload is None:
                    break
                if ftype == 0x4 and not (fflags & 0x1):
                    conn.sendall(h2_frame(0x4, 0x1, 0, b""))
                elif ftype == 0x1:  # HEADERS
                    h2_streams_seen.append(sid)
                    if b"/h2redir" in payload:
                        blk = h2_lit(b":status", b"302") + h2_lit(b"location", b"/h2gz")
                        conn.sendall(h2_frame(0x1, 0x5, sid, blk))
                    elif b"/h2gz" in payload:
                        # Exercise HPACK Huffman decoding on value "gzip": g=0x26(6) z=0x7b(7) i=0x06(5) p=0x2b(6) -> 9b d9 ab
                        blk = bytes([0x80 | 8, 0x00, 16]) + b"content-encoding" + bytes([0x80 | 3, 0x9b, 0xd9, 0xab])
                        conn.sendall(h2_frame(0x1, 0x4, sid, blk))
                        for off in range(0, len(gz_body), 8192):
                            chunk = gz_body[off:off + 8192]
                            ef = 0x1 if off + 8192 >= len(gz_body) else 0x0
                            conn.sendall(h2_frame(0x0, ef, sid, chunk))
                    else:
                        blk = bytes([0x80 | 8]) + h2_lit(b"x-proto", b"h2")
                        conn.sendall(h2_frame(0x1, 0x4, sid, blk))
                        conn.sendall(h2_frame(0x0, 0x1, sid, b"hello-h2"))
        finally:
            conn.close()

    # 2a. h2c prior-knowledge over TCP
    h2c_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    h2c_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    h2c_sock.bind(("127.0.0.1", 0))
    h2c_sock.listen(8)
    h2c_port = h2c_sock.getsockname()[1]
    stop_h2c = threading.Event()
    def h2c_loop():
        h2c_sock.settimeout(0.2)
        while not stop_h2c.is_set():
            try:
                c, _ = h2c_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=serve_h2_conn, args=(c,), daemon=True).start()
    threading.Thread(target=h2c_loop, daemon=True).start()
    try:
        h2_streams_seen.clear()
        assert run(SCURL, "--http2-prior-knowledge", f"http://127.0.0.1:{h2c_port}/hello") == b"hello-h2"
        h2_streams_seen.clear()
        assert run(SCURL, "--http2-prior-knowledge", "-L", "--compressed", f"http://127.0.0.1:{h2c_port}/h2redir") == gz_plain
        assert h2_streams_seen == [1, 3], f"expected multiplexed h2 redirect streams [1, 3], got {h2_streams_seen}"
        print("http/2 h2c checks passed")
    finally:
        stop_h2c.set()
        h2c_sock.close()

    # 2b. HTTP/2 over TLS 1.3 ALPN ("h2")
    if shutil.which("openssl"):
        ca_crt, srv_crt, srv_key = make_test_certs(tmp)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        h2s_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        h2s_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        h2s_sock.bind(("127.0.0.1", 0))
        h2s_sock.listen(8)
        h2s_port = h2s_sock.getsockname()[1]
        stop_h2s = threading.Event()
        def h2s_loop():
            h2s_sock.settimeout(0.2)
            while not stop_h2s.is_set():
                try:
                    c, _ = h2s_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                def handle_tls(raw):
                    try:
                        tls = ctx.wrap_socket(raw, server_side=True)
                    except OSError:
                        raw.close()
                        return
                    if tls.selected_alpn_protocol() == "h2":
                        serve_h2_conn(tls)
                    else:
                        tls.close()
                threading.Thread(target=handle_tls, args=(c,), daemon=True).start()
        threading.Thread(target=h2s_loop, daemon=True).start()
        try:
            h2_streams_seen.clear()
            assert run(SCURL, "--http2", "--cacert", str(ca_crt), "-L", "--compressed", f"https://127.0.0.1:{h2s_port}/h2redir") == gz_plain
            assert h2_streams_seen == [1, 3], f"expected ALPN h2 redirect streams [1, 3], got {h2_streams_seen}"
            print("http/2 tls 1.3 ALPN checks passed")
        finally:
            stop_h2s.set()
            h2s_sock.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", action="store_true")
    options = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as tmp:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            checks(f"http://127.0.0.1:{server.server_port}", Path(tmp), options.bench)
            extra_tls_and_ipv6_checks(Path(tmp))
            extra_gzip_keepalive_and_h2_checks(Path(tmp))
        finally:
            server.shutdown()
