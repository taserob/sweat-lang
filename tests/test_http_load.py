"""Exercise real loopback connections, background work and shutdown with idle peers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import http.client
import json
from pathlib import Path
import selectors
import shutil
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def exercise(cmd, clients, batches):
    with ExitStack() as stack:
        proc = stack.enter_context(subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True))
        stack.callback(proc.kill)
        selector = stack.enter_context(selectors.DefaultSelector())
        selector.register(proc.stdout, selectors.EVENT_READ)
        assert selector.select(10), "server startup timed out"
        greeting = proc.stdout.readline().strip()
        assert greeting.startswith("port="), greeting
        addr = ("127.0.0.1", int(greeting[5:]))

        def connection():
            return http.client.HTTPConnection(*addr, timeout=15)

        def worker(index):
            for batch in range(batches):
                with closing(connection()) as client:
                    for part, length in enumerate((0, 31, 1536, 16000)):
                        body = f"{index}-{batch}-{part}-".encode() + b"x" * length
                        client.request("POST", "/work", body)
                        response = client.getresponse()
                        assert response.status == 200 and response.read() == body
                if batch % 4 == 0:
                    # Client abandons a partial upload. No callback should run.
                    with socket.create_connection(addr, timeout=5) as peer:
                        peer.sendall(b"POST /work HTTP/1.1\r\nHost: local\r\nContent-Length: 20\r\n\r\nx")

        with ThreadPoolExecutor(max_workers=clients) as executor:
            list(executor.map(worker, range(clients)))
        expected = clients * batches * 4
        # A stream of tiny chunks spans several compactions. A pipelined
        # request sharing the last receive buffer must survive each one.
        header = b"POST /work HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n"
        following = (b"POST /work HTTP/1.1\r\nHost: local\r\nContent-Length: 4\r\n"
                     b"Connection: close\r\n\r\nnext")
        with socket.create_connection(addr, timeout=10) as peer, peer.makefile("rb") as stream:
            peer.sendall(header + b"1\r\na\r\n" * 9000 + b"0\r\nX-Test: yes\r\n\r\n" + following)
            for payload in (b"a" * 9000, b"next"):
                assert stream.readline().startswith(b"HTTP/1.1 200 ")
                headers = http.client.parse_headers(stream)
                assert int(headers["Content-Length"]) == len(payload)
                assert stream.read(len(payload)) == payload
            expected += 2
        for wire, status in (
            (b"1;" + b"x" * 255 + b"\r\na\r\n0\r\n\r\n", 400),
            (b"0\r\nX: " + b"x" * 1022 + b"\r\n\r\n", 431),
        ):
            with socket.create_connection(addr, timeout=5) as peer:
                peer.sendall(header + wire)
                with http.client.HTTPResponse(peer) as reply:
                    reply.begin()
                    assert reply.status == status, reply.status
                    reply.read()
        with closing(connection()) as client:
            client.request("POST", "/work", b"x" * 16385)
            rejected = client.getresponse()
            assert rejected.status == 413
            rejected.read()

        # Keep workers waiting in a partial header, body and between requests.
        for data in (b"POST /work HTTP/1.1\r\nHost: ",
                     b"POST /work HTTP/1.1\r\nHost: local\r\nContent-Length: 20\r\n\r\nx"):
            peer = stack.enter_context(socket.create_connection(addr, timeout=5))
            peer.sendall(data)
        idle = stack.enter_context(closing(connection()))
        idle.request("POST", "/work", b"idle")
        response = idle.getresponse()
        assert response.read() == b"idle" and not response.will_close
        expected += 1
        start = time.monotonic()
        control = stack.enter_context(closing(connection()))
        control.request("POST", "/stop", b"")
        stop = control.getresponse()
        assert stop.read() == b"stopped" and stop.will_close
        # Wait while all peers remain open. Socket timeouts are ten seconds.
        assert proc.wait(timeout=4) == 0
        elapsed = time.monotonic() - start
        assert proc.stdout.read().splitlines() == [f"handled={expected}", "drained"]
        print(f"{expected} requests, {clients} clients, drained in {elapsed:.3f}s")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--clients", type=int, default=24)
    parser.add_argument("--batches", type=int, default=16)
    parser.add_argument("--aarch64", action="store_true")
    parser.add_argument("--memcheck", action="store_true", help="also check a small workload under Valgrind")
    args = parser.parse_args()
    assert args.clients > 0 and args.batches > 0
    with tempfile.TemporaryDirectory(prefix="sweat-load-") as tmp:
        app = Path(tmp)
        (app / "src").mkdir()
        shutil.copyfile(ROOT / "tests/concurrency/http.swt", app / "src/main.swt")
        (app / "sweat.json").write_text(json.dumps({
            "name": "load", "src": "src",
            "dependencies": {"service": {"path": str(ROOT / "packages/service")}}
        }))
        binary = app / "server"
        build = [args.compiler.resolve(), "build", app, "--no-cache", "--human", "-o", binary]
        subprocess.run([*build, "--no-opt", "--features", "leak-check"], check=True, timeout=60)
        exercise([binary], 8, 2)
        subprocess.run([*build, "--release"], check=True, timeout=60)
        exercise([binary], args.clients, args.batches)
        if args.memcheck:
            from test_memcheck import memcheck_command, verify_report
            log = app / "http.log"
            exercise([*memcheck_command(log), binary], 8, 3)
            verify_report(log)
            subprocess.run([*build, "--release", "--hardened", "--valgrind"], check=True, timeout=60)
            log = app / "http-objects.log"
            try:
                exercise([*memcheck_command(log), "--leak-check=full",
                          "--errors-for-leak-kinds=all", binary], 8, 3)
            except Exception:
                if log.exists():
                    print(log.read_text()[-4000:])
                raise
            verify_report(log)
            assert "in use at exit: 0 bytes in 0 blocks" in log.read_text()
        if args.aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if not qemu:
                parser.error("--aarch64 requires QEMU")
            subprocess.run([*build, "--release", "--target", "aarch64"], check=True, timeout=60)
            exercise([qemu, binary], 8, 2)


if __name__ == "__main__":
    main()
