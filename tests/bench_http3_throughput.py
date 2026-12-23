#!/usr/bin/env python3
"""Loopback pipelined HTTP/3 throughput benchmark (127.0.0.1 only).

Builds tests/fixtures/http3_pipeline.swt and runs W independent
single-connection pipelined client/server process pairs concurrently
(each pair is one process with threaded client+server over loopback UDP),
for W in 1, 4, 8, 16 and QPACK modes fixed vs dynamic. Reports measured
requests/second, QPACK header+instruction bytes from each side's
qpack_stats, and dynamic-vs-fixed savings. Zero errors required.
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_net_server import make_ca_and_leaf

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "http3_pipeline.swt"


def parse_line(out, who):
    m = re.search(rf"{who} (?:elapsed_ms=\d+ )?header=(\d+) instr=(\d+) encoder=(\d+) decoder=(\d+) refs=(\d+)", out)
    if not m:
        return None
    return {"header": int(m.group(1)), "instr": int(m.group(2)),
            "encoder": int(m.group(3)), "decoder": int(m.group(4)), "refs": int(m.group(5))}


def run_pair(args):
    exe, certs, qmode, count, window = args
    t0 = time.perf_counter()
    proc = subprocess.run([str(exe), *certs, qmode, str(count), str(window)],
                          capture_output=True, text=True, timeout=300)
    return time.perf_counter() - t0, proc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    parser.add_argument("--workers", default="1,4,8,16")
    parser.add_argument("--count", type=int, default=5000)
    parser.add_argument("--window", type=int, default=64)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    workers = [int(w) for w in args.workers.split(",") if w]
    report = {"count_per_connection": args.count, "window": args.window, "scenarios": {}}
    with tempfile.TemporaryDirectory(prefix="sweat-h3-bench-") as tmp:
        root = Path(tmp)
        certs = make_ca_and_leaf(tmp, "ed25519", "h3bench")
        exe = root / "pipeline"
        subprocess.run([str(args.compiler), "build", str(FIXTURE), "--release",
                        "--no-cache", "-o", str(exe)], check=True, timeout=300)
        for qmode in ("fixed", "dynamic"):
            for w in workers:
                jobs = [(exe, certs, qmode, args.count, args.window)] * w
                t0 = time.perf_counter()
                with ThreadPoolExecutor(max_workers=w) as pool:
                    results = list(pool.map(run_pair, jobs))
                wall = time.perf_counter() - t0
                errors = 0
                max_elapsed_ms = 0
                c_header = c_instr = s_header = s_instr = 0
                for _, proc in results:
                    if proc.returncode != 0 or "PIPELINE_OK" not in proc.stdout:
                        errors += 1
                        continue
                    em = re.search(r"elapsed_ms=(\d+)", proc.stdout)
                    if em:
                        max_elapsed_ms = max(max_elapsed_ms, int(em.group(1)))
                    cs, ss = parse_line(proc.stdout, "client"), parse_line(proc.stdout, "server")
                    if cs and ss:
                        c_header += cs["header"]; c_instr += cs["instr"]
                        s_header += ss["header"]; s_instr += ss["instr"]
                    else:
                        errors += 1
                total = w * args.count
                row = {
                    "workers": w, "requests": total, "wall_s": round(wall, 3),
                    "req_per_s": round(total / wall, 1),
                    "steady_req_per_s": round(total / (max_elapsed_ms / 1000.0), 1) if max_elapsed_ms else 0,
                    "handshake_and_spawn_wall_s": round(wall - max_elapsed_ms / 1000.0, 3),
                    "client_header_bytes": c_header, "client_instruction_bytes": c_instr,
                    "server_header_bytes": s_header, "server_instruction_bytes": s_instr,
                    "errors": errors,
                }
                report["scenarios"][f"{qmode}-{w}"] = row
                print(f"{qmode:7} workers={w:2} requests={total:6} wall={wall:6.3f}s "
                      f"req/s={row['req_per_s']:9.1f} steady={row['steady_req_per_s']:9.1f} client_hdr={c_header} server_hdr={s_header} errors={errors}")
        for w in workers:
            f = report["scenarios"][f"fixed-{w}"]; d = report["scenarios"][f"dynamic-{w}"]
            fb = f["client_header_bytes"] + f["server_header_bytes"]
            db = d["client_header_bytes"] + d["server_header_bytes"]
            saved = 100.0 * (fb - db) / fb if fb else 0.0
            print(f"workers={w:2}: dynamic vs fixed header bytes {db} vs {fb} ({saved:+.1f}%), "
                  f"req/s dynamic {d['req_per_s']:.0f} vs fixed {f['req_per_s']:.0f}")
            assert f["errors"] == 0 and d["errors"] == 0
    text = json.dumps(report, indent=2)
    if args.out:
        args.out.write_text(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
