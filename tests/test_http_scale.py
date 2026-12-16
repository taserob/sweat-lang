"""Opt-in loopback capacity check. Four independent Sweat HTTP worker processes."""
import argparse
import asyncio
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def request(path, payload):
    return (f"POST /{path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(payload)}\r\n\r\n".encode()
            + payload)


async def verify(reader, payload):
    head = await reader.readuntil(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200 "), head
    assert f"content-length: {len(payload)}\r\n".encode() in head.lower(), head
    assert await reader.readexactly(len(payload)) == payload


async def exchange(reader, writer, index, batch):
    try:
        bodies = [f"{batch}/{index}/{i}".encode() for i in range(8)]
        writer.write(b"".join(request("work", body) for body in bodies))
        await writer.drain()
        for body in bodies:
            await verify(reader, body)
        assert await reader.read() == b""
    finally:
        writer.close()
        await writer.wait_closed()


async def exercise(exe, workers, clients, batches):
    servers, ports = [], []
    try:
        for _ in range(workers):
            server = await asyncio.create_subprocess_exec(exe, stdout=asyncio.subprocess.PIPE)
            servers.append(server)
            greeting = await asyncio.wait_for(server.stdout.readline(), 10)
            assert greeting.startswith(b"port="), greeting
            ports.append(int(greeting[5:]))
        started = time.monotonic()
        for batch in range(batches):
            # Hold every connection open before releasing this wave of requests.
            peers = await asyncio.wait_for(asyncio.gather(*(
                asyncio.open_connection("127.0.0.1", ports[i % workers])
                for i in range(clients))), 20)
            await asyncio.wait_for(asyncio.gather(*(
                exchange(r, w, i, batch) for i, (r, w) in enumerate(peers))), 30)
            if (batch + 1) % 16 == 0:
                print(f"{(batch + 1)*clients*8:,} responses verified", flush=True)
        elapsed = time.monotonic() - started
        for server, port in zip(servers, ports):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(request("stop", b""))
            await asyncio.wait_for(verify(reader, b"stopped"), 5)
            writer.close()
            await writer.wait_closed()
            assert await asyncio.wait_for(server.wait(), 5) == 0
            assert (await server.stdout.read()).decode().splitlines() == [
                f"handled={clients // workers * batches * 8}", "drained"]
        total = batches * clients * 8
        print(f"{total:,} responses across {workers} processes, {clients} simultaneous TCP clients, "
              f"{elapsed:.2f}s, {total/elapsed:,.0f} requests/s including client setup and validation")
    finally:
        for server in servers:
            if server.returncode is None:
                server.kill()
                await server.wait()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without Python -O so response and shutdown checks are enabled.")
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat")
    parser.add_argument("--processes", type=int, default=4)
    parser.add_argument("--clients", type=int, default=2048)
    parser.add_argument("--batches", type=int, default=128)
    args = parser.parse_args()
    if min(args.processes, args.clients, args.batches) < 1 or args.clients % args.processes:
        parser.error("positive counts required with equal numbers of clients per process")
    with tempfile.TemporaryDirectory(prefix="sweat-scale-") as tmp:
        app = Path(tmp)
        (app / "src").mkdir()
        shutil.copyfile(ROOT / "tests/concurrency/http.swt", app / "src/main.swt")
        (app / "sweat.json").write_text(json.dumps({"name": "load", "dependencies": {
            "service": {"path": str(ROOT / "packages/service")}}}))
        exe = app / "server"
        subprocess.run([args.compiler.resolve(), "build", app, "--release", "--no-cache",
                        "--human", "-o", exe], check=True, timeout=60)
        asyncio.run(exercise(exe, args.processes, args.clients, args.batches))
