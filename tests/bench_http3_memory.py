"""Measure private pages with one live HTTP/3 connection per Linux process."""
import argparse
import contextlib
import json
from pathlib import Path
import select
import statistics
import subprocess
import tempfile
import time

from test_net_server import make_ca_and_leaf


def until(proc, prefix):
    deadline = time.monotonic() + 15
    output = []
    while select.select([proc.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
        line = proc.stdout.readline()
        if not line:
            break
        text = line.decode().strip()
        output.append(text)
        if text.startswith(prefix):
            return text[len(prefix):], output
    raise RuntimeError(f"missing {prefix}: {output}")


@contextlib.contextmanager
def role(exe, *args):
    with subprocess.Popen([exe, *args, "8", "5000", "measure"], bufsize=0,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()


def private_kib(proc):
    pages = Path(f"/proc/{proc.pid}/smaps_rollup").read_text()
    return sum(int(line.split()[1]) for line in pages.splitlines()
               if line.startswith(("Private_Clean:", "Private_Dirty:")))


def sample(exe, certs, mode, workload):
    ca, cert, key = certs
    with role(exe, "server", cert, key, mode, workload) as server:
        port, _ = until(server, "PORT=")
        with role(exe, "client", port, ca, mode, workload) as client:
            result = {}
            for name, proc in (("client", client), ("server", server)):
                _, output = until(proc, "MEASURE")
                assert any("requests_ok=8 " in s and "header_mismatches=0 " in s
                           for s in output), output
                result[name] = private_kib(proc)
            for proc in (server, client):
                proc.stdin.write(b"\n")
            assert server.wait(timeout=10) == client.wait(timeout=10) == 0
            return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    p.add_argument("--pairs", type=int, default=15)
    p.add_argument("--out", type=Path)
    args = p.parse_args()
    if args.pairs <= 0:
        p.error("positive --pairs required")
    report = {}
    with tempfile.TemporaryDirectory(prefix="http3-memory-") as tmp:
        certs = make_ca_and_leaf(tmp, "ed25519", "mem")
        exe = Path(tmp) / "bench"
        fixture = Path(__file__).parent / "fixtures/http3_bench.swt"
        subprocess.run([args.compiler, "build", fixture, "--release", "--no-cache",
                        "-o", exe], check=True, timeout=120)
        for workload in ("safe", "highcard"):
            rows = []
            for i in range(args.pairs):
                modes = ("fixed", "dynamic") if i % 2 == 0 else ("dynamic", "fixed")
                rows.append({m: sample(exe, certs, m, workload) for m in modes})
            report[workload] = rows
            for side in ("client", "server"):
                medians = {m: statistics.median(r[m][side] for r in rows) for m in modes}
                delta = statistics.median(r["dynamic"][side] - r["fixed"][side] for r in rows)
                print(workload, side, "private KiB", medians, "paired median change", delta)
    if args.out:
        args.out.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
