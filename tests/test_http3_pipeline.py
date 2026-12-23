#!/usr/bin/env python3
"""Pipelined multi-stream HTTP/3 over one loopback QUIC connection.

Runs tests/fixtures/http3_pipeline.swt (client and server in one process
over 127.0.0.1): the client queues batches of requests with
``send_request_async`` + ``flush`` and collects them with
``poll_responses`` while the server uses ``poll_requests`` /
``queue_response``. Cases carry 129..1000 requests over a single
connection, proving MAX_STREAMS/MAX_DATA replenishment and bounded slot
recycling (the raw connection limit stays 8 — see
tests/fixtures/quic/stream_connection.swt). Dynamic QPACK must reference
its table (references > 0) and beat fixed-mode header bytes on identical
workloads; authorization/cookie headers are asserted byte-intact at the
server on every request.
"""
import argparse
import random
import re
import select
import socket
import subprocess
import threading
import time
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_net_server import make_ca_and_leaf

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "http3_pipeline.swt"

CASES = [
    ("dynamic", 129, 64),
    ("dynamic", 600, 64),
    ("fixed", 600, 64),
    ("dynamic", 512, 100),
]


def parse_stats(out, who):
    m = re.search(
        rf"{who} elapsed_ms=(\d+)? ?header=(\d+) instr=(\d+) encoder=(\d+) decoder=(\d+) refs=(\d+)",
        out,
    )
    if not m:
        m = re.search(rf"{who} header=(\d+) instr=(\d+) encoder=(\d+) decoder=(\d+) refs=(\d+)", out)
        if not m:
            raise AssertionError(f"missing {who} stats in:\n{out}")
        return {"header": int(m.group(1)), "instr": int(m.group(2)),
                "encoder": int(m.group(3)), "decoder": int(m.group(4)), "refs": int(m.group(5))}
    return {"header": int(m.group(2)), "instr": int(m.group(3)),
            "encoder": int(m.group(4)), "decoder": int(m.group(5)), "refs": int(m.group(6))}


def run_loss_case(exe, certs, count=300, window=64, rate=0.05, seed=7):
    """Split client/server processes behind a dropping UDP proxy (loopback
    only). Drops apply solely to short-header (1-RTT) packets, with a burst
    guard so loss recovery stays inside the request timeouts."""
    rng = random.Random(seed)
    pc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    pc.bind(("127.0.0.1", 0))
    ps = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ps.bind(("127.0.0.1", 0))
    server = subprocess.Popen(
        [str(exe), *certs, "dynamic", str(count), str(window), "server"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    client = None
    drops = {"c2s": 0, "s2c": 0}
    try:
        line = server.stdout.readline()
        assert line.startswith("PORT="), line
        sport = int(line.strip().split("=")[1])
        server_addr = ("127.0.0.1", sport)
        client = subprocess.Popen(
            [str(exe), *certs, "dynamic", str(count), str(window), "client", str(pc.getsockname()[1])],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        client_addr = None
        consec = {"c2s": 0, "s2c": 0}
        deadline = time.time() + 180
        while time.time() < deadline:
            if client.poll() is not None and server.poll() is not None:
                break
            try:
                ready, _, _ = select.select([pc, ps], [], [], 0.2)
            except (OSError, ValueError):
                break
            for sock in ready:
                data, addr = sock.recvfrom(65535)
                if sock is pc:
                    client_addr = addr
                    direction, dest = "c2s", server_addr
                else:
                    if client_addr is None:
                        continue
                    direction, dest = "s2c", client_addr
                short = len(data) > 0 and (data[0] & 0x80) == 0
                if short and consec[direction] < 2 and rng.random() < rate:
                    consec[direction] += 1
                    drops[direction] += 1
                    continue
                consec[direction] = 0
                (ps if sock is pc else pc).sendto(data, dest)
        cout, cerr = client.communicate(timeout=30)
        sout, serr = server.communicate(timeout=30)
    finally:
        for proc in (client, server):
            if proc is not None and proc.poll() is None:
                proc.kill()
        pc.close(); ps.close()
    assert "PIPELINE_OK" in cout, (cout, cerr)
    assert "SERVER_DONE" in sout, (sout, serr)
    assert drops["c2s"] > 0 and drops["s2c"] > 0, drops
    cs = parse_stats(cout, "client")
    print(f"loss case: count={count} window={window} rate={rate} drops={drops} "
          f"client header={cs['header']} refs={cs['refs']}")
    return drops


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-h3-pipeline-") as tmp:
        root = Path(tmp)
        certs = make_ca_and_leaf(tmp, "ed25519", "h3pipe")
        results = {}
        for mode_name, flags in (("release", ["--release"]), ("no-opt", ["--no-opt"])):
            exe = root / f"pipeline-{mode_name}"
            subprocess.run([str(args.compiler), "build", str(FIXTURE), *flags,
                            "--no-cache", "-o", str(exe)], check=True, timeout=300)
            cases = CASES if mode_name == "release" else [("dynamic", 200, 64)]
            for qmode, count, window in cases:
                proc = subprocess.run(
                    [str(exe), *certs, qmode, str(count), str(window)],
                    capture_output=True, text=True, timeout=180)
                assert proc.returncode == 0 and "PIPELINE_OK" in proc.stdout, (
                    mode_name, qmode, count, window, proc.stdout, proc.stderr)
                cs = parse_stats(proc.stdout, "client")
                ss = parse_stats(proc.stdout, "server")
                results[(mode_name, qmode, count, window)] = (cs, ss)
                print(f"{mode_name} {qmode} count={count} window={window}: "
                      f"client header={cs['header']} instr={cs['instr']} refs={cs['refs']}; "
                      f"server header={ss['header']} instr={ss['instr']} refs={ss['refs']}")
        dyn = results[("release", "dynamic", 600, 64)][0]
        fix = results[("release", "fixed", 600, 64)][0]
        assert dyn["refs"] > 0 and fix["refs"] == 0 and fix["instr"] == 0, (dyn, fix)
        assert dyn["header"] < fix["header"], (dyn, fix)
        dyn_s = results[("release", "dynamic", 600, 64)][1]
        fix_s = results[("release", "fixed", 600, 64)][1]
        assert dyn_s["header"] < fix_s["header"], (dyn_s, fix_s)
        run_loss_case(root / "pipeline-release", certs)
        print(f"600 pipelined requests on one connection: dynamic client header bytes "
              f"{dyn['header']} vs fixed {fix['header']} "
              f"({100.0 * (fix['header'] - dyn['header']) / fix['header']:.1f}% saved), "
              f"server {dyn_s['header']} vs {fix_s['header']}")
    print("http3 pipeline: all cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
