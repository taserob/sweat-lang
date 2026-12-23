#!/usr/bin/env python3
"""Live static-vs-dynamic HTTP/3 (QPACK) benchmark for Sweat 1.1.7.

Builds ``tests/fixtures/http3_bench.swt`` with the supplied compiler and
runs real ``std.quic`` HTTP/3 client/server process pairs against each
other on loopback, behind a deterministic UDP forwarding proxy:

    http3_bench client -> loss proxy -> http3_bench server
                          (127.0.0.1)   (127.0.0.1)

The proxy never drops handshake traffic: loss applies only to
short-header (1-RTT) packets, which by RFC 9000 cannot be sent before
handshake keys are in use.  Initial / 0-RTT / Handshake / Retry
long-header packets are always forwarded.  Dropping is decided by a
``random.Random`` seeded per connection from ``--seed``, so a scenario
is reproducible from its seed; the proxy still reports the *actual*
per-direction packet/byte/drop counts it applied.  A burst guard
forwards the next eligible packet after two consecutive drops in one
direction, keeping QUIC loss recovery (retransmission / PTO) inside the
per-request timeout instead of manufacturing idle-timeout deaths.

Benchmark shape
---------------
* Modes: ``fixed`` (static QPACK table only) vs ``dynamic`` (dynamic
  table), via ``Http3Client.connect_ipv4_with_qpack`` /
  ``Http3Server.accept_with_qpack`` in the fixture.  Original methods
  and 0-RTT remain static and are not exercised here.
* Workloads: ``safe`` repeats long non-static values (user-agent,
  accept-language, accept, content-type, cache-control, synthetic
  authorization/cookie on requests; server/set-cookie on responses);
  ``highcard`` mints fresh values per request (see the fixture).
* Each connection carries one sequential batch of
  ``--requests-per-connection`` requests (default 8, hard cap 8:
  never more than one bidirectional stream in flight, well within
  ``Q_BIDI_LIMIT=8``), then both processes exit.  Many fresh
  connections are aggregated per scenario; counts are kept per
  connection in the JSON report.
* Header equality: both sides rebuild the exact expected request /
  response header lists independently and compare them, so corruption
  or QPACK divergence under loss is a counted mismatch, not a pass.
* Bytes: each side reports ``h3.qpack_stats()`` (``header_bytes``,
  ``instruction_bytes``, ``encoder_bytes``, ``decoder_bytes``,
  ``references``) for its outbound direction -- client counters cover
  request headers, server counters cover response headers.
  ``instruction_bytes`` counts feedback when transmitted.
* Latency: the client stamps ``monotonic_ns()`` around each successful
  request; samples are pooled across connections and reported as
  p50/p95/p99 (nearest-rank) with the sample count.
* Memory: the fixture reports ``heap_live_count()`` (live allocation
  count) around the connection; retained-memory measurement in bytes
  is done separately by the caller and is intentionally not faked
  here.

Failures are data: per-request errors, timeouts and mismatches under
loss are counted and reported, processes are always killed/reaped so
the benchmark cannot hang, and remaining connections/scenarios still
run.  Exit status is 0 when a full report was produced (loss-scenario
failures included); it is 1 on header mismatches or any failed no-loss
connection, and 2 on build/certificate/infrastructure errors.

Examples
--------
    python3 tests/bench_http3.py --compiler build/sweat-stage2
    python3 tests/bench_http3.py --compiler PATH --quick --json
    python3 tests/bench_http3.py --compiler PATH --connections 20 \\
        --requests-per-connection 8 --loss-rates 0,0.02,0.05 \\
        --seed 20260701 --out /tmp/opencode/http3-report.json
"""

import argparse
import json
import os
import random
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
sys.path.insert(0, str(HERE))

Q_BIDI_LIMIT = 8
STATS_FIELDS = ("header_bytes", "instruction_bytes", "encoder_bytes", "decoder_bytes", "references")


# ---------------------------------------------------------------------------
# Certificates (loopback CA + leaf, same recipe as tests/test_t3_proto_taseos.py)
# ---------------------------------------------------------------------------

def make_certs(td):
    try:
        from test_net_server import make_ca_and_leaf
        return make_ca_and_leaf(td, "ed25519", "h3bench")
    except Exception:
        # Self-contained fallback with identical openssl recipe.
        def run(cmd):
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
            if r.returncode != 0:
                raise RuntimeError(f"openssl failed ({cmd}): {r.stderr}")
        ca_key = os.path.join(td, "h3bench_ca.key")
        ca_cert = os.path.join(td, "h3bench_ca.pem")
        srv_key = os.path.join(td, "h3bench_srv.key")
        srv_csr = os.path.join(td, "h3bench_srv.csr")
        srv_cert = os.path.join(td, "h3bench_srv.pem")
        ext_f = os.path.join(td, "h3bench_ext.cnf")
        with open(ext_f, "w") as f:
            f.write("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
                    "extendedKeyUsage=serverAuth\n"
                    "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n")
        run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", ca_key])
        run(["openssl", "req", "-x509", "-new", "-key", ca_key, "-subj", "/CN=h3bench-CA",
             "-days", "7", "-out", ca_cert])
        run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", srv_key])
        run(["openssl", "req", "-new", "-key", srv_key, "-subj", "/CN=localhost", "-out", srv_csr])
        run(["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_cert, "-CAkey", ca_key,
             "-CAcreateserial", "-days", "7", "-extfile", ext_f, "-out", srv_cert])
        return ca_cert, srv_cert, srv_key


# ---------------------------------------------------------------------------
# Deterministic loss proxy (UDP relay, loss only after the handshake)
# ---------------------------------------------------------------------------

def packet_class(first_byte):
    if first_byte & 0x80:
        long_type = (first_byte >> 4) & 0x03
        return {0: "initial", 1: "zero_rtt", 2: "handshake", 3: "retry"}[long_type]
    return "short_1rtt"


def _dir_counters():
    return {
        "packets_seen": 0,
        "packets_forwarded": 0,
        "packets_dropped": 0,
        "bytes_seen": 0,
        "bytes_forwarded": 0,
        "bytes_dropped": 0,
        "eligible_packets": 0,
        "burst_guard_forwards": 0,
        "by_class": {},
    }


class LossProxy:
    """One-connection UDP relay between client peer and the real server."""

    def __init__(self, server_addr, loss_rate, seed, max_consecutive_drops=2):
        self.server_addr = server_addr
        self.loss_rate = loss_rate
        self.seed = seed
        self.max_consecutive_drops = max_consecutive_drops
        self.rng = random.Random(seed)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.05)
        self.port = self.sock.getsockname()[1]
        self.client_addr = None
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True, name="h3bench-proxy")
        self.counters = {"client_to_server": _dir_counters(), "server_to_client": _dir_counters()}
        self._seen_handshake = {"client_to_server": False, "server_to_client": False}
        self._post_handshake = False
        self._consecutive_drops = {"client_to_server": 0, "server_to_client": 0}
        self.lock = threading.Lock()

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        self.thread.join(timeout=3)
        try:
            self.sock.close()
        except OSError:
            pass
        with self.lock:
            return json.loads(json.dumps(self.counters))

    def _loop(self):
        while not self.stop_event.is_set():
            try:
                data, sender = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self._handle(data, sender)

    def _handle(self, data, sender):
        if sender == self.server_addr:
            direction = "server_to_client"
            dest = self.client_addr
        else:
            direction = "client_to_server"
            if self.client_addr is None:
                self.client_addr = sender
            elif sender != self.client_addr:
                return  # foreign sender: ignore, never relay to a third party
            dest = self.server_addr
        if dest is None or not data:
            return
        cls = packet_class(data[0])
        with self.lock:
            c = self.counters[direction]
            c["packets_seen"] += 1
            c["bytes_seen"] += len(data)
            c["by_class"][cls] = c["by_class"].get(cls, 0) + 1
            if cls == "handshake":
                self._seen_handshake[direction] = True
            if self._seen_handshake["client_to_server"] and self._seen_handshake["server_to_client"]:
                self._post_handshake = True
            # Short-header packets are 1-RTT by construction: the sender
            # already switched to post-handshake keys (the first such
            # packet also flips _post_handshake below).  Long-header
            # Initial/0-RTT/Handshake/Retry packets are never dropped.
            eligible = cls == "short_1rtt"
            drop = False
            if eligible and self.loss_rate > 0:
                c["eligible_packets"] += 1
                if self.rng.random() < self.loss_rate:
                    if self._consecutive_drops[direction] >= self.max_consecutive_drops:
                        c["burst_guard_forwards"] += 1
                        self._consecutive_drops[direction] = 0
                    else:
                        drop = True
            if drop:
                c["packets_dropped"] += 1
                c["bytes_dropped"] += len(data)
                self._consecutive_drops[direction] += 1
                return
            self._consecutive_drops[direction] = 0
            self._post_handshake = self._post_handshake or cls == "short_1rtt"
            c["packets_forwarded"] += 1
            c["bytes_forwarded"] += len(data)
        try:
            self.sock.sendto(data, dest)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Parsing / statistics helpers
# ---------------------------------------------------------------------------

_RESULT_RE = re.compile(r"(?P<key>[a-z_]+)=(?P<value>[^\s]+)")


def parse_result(stdout_text, role):
    """Return the RESULT key=value dict for `role`, or None."""
    if not stdout_text:
        return None
    for line in stdout_text.splitlines():
        if line.startswith("RESULT ") and f"role={role}" in line:
            return dict(_RESULT_RE.findall(line))
    return None


def parse_int_field(result, field):
    if not result or field not in result:
        return None
    try:
        return int(result[field])
    except ValueError:
        return None


def parse_samples(result):
    if not result or "lat_samples_ns" not in result:
        return []
    out = []
    for tok in result["lat_samples_ns"].split(","):
        tok = tok.strip()
        if tok:
            try:
                out.append(int(tok))
            except ValueError:
                pass
    return out


def percentile_nearest_rank(sorted_values, pct):
    if not sorted_values:
        return None
    idx = max(0, -(-pct * len(sorted_values) // 100) - 1)  # ceil(pct/100*n)-1
    return sorted_values[idx]


def latency_summary(samples_ns):
    if not samples_ns:
        return {"samples": 0, "p50_ms": None, "p95_ms": None, "p99_ms": None,
                "min_ms": None, "max_ms": None, "mean_ms": None}
    s = sorted(samples_ns)
    def ms(v):
        return None if v is None else v / 1_000_000.0
    return {
        "samples": len(s),
        "p50_ms": ms(percentile_nearest_rank(s, 50)),
        "p95_ms": ms(percentile_nearest_rank(s, 95)),
        "p99_ms": ms(percentile_nearest_rank(s, 99)),
        "min_ms": ms(s[0]),
        "max_ms": ms(s[-1]),
        "mean_ms": ms(sum(s) / len(s)),
    }


def sum_stats(per_connection_results, side):
    totals = {field: 0 for field in STATS_FIELDS}
    seen = False
    for entry in per_connection_results:
        result = entry.get(side)
        if not result:
            continue
        seen = True
        for field in STATS_FIELDS:
            value = parse_int_field(result, field)
            if value is not None:
                totals[field] += value
    return totals if seen else {field: 0 for field in STATS_FIELDS}


def heap_summary(per_connection_results, side):
    keys = ("heap_live_before", "heap_live_after_connect", "heap_live_after_requests")
    out = {}
    for key in keys:
        vals = [parse_int_field(e.get(side), key) for e in per_connection_results]
        vals = [v for v in vals if v is not None]
        out[key] = {"sum": sum(vals), "max": max(vals) if vals else None, "samples": len(vals)}
    return out


def derived_seed(base_seed, workload, loss_rate, conn_index=None):
    # Paired runs start with the same random draws. The extra QPACK
    # packets can still change both the number and timing of losses.
    material = f"{base_seed}:{workload}:{loss_rate}"
    if conn_index is not None:
        material += f":{conn_index}"
    return zlib.crc32(material.encode()) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# One connection: fresh server + proxy + client processes
# ---------------------------------------------------------------------------

def _reap(proc, timeout):
    """communicate() with kill fallback; returns (stdout, stderr, timed_out)."""
    try:
        out, err = proc.communicate(timeout=timeout)
        return out or "", err or "", False
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            out, err = proc.communicate(timeout=5)
            return out or "", err or "", True
        except subprocess.TimeoutExpired:
            return "", "", True


def run_connection(binary, ca, cert, key, mode, workload, loss_rate, seed, conn_index, nreq, timeout_ms, conn_timeout_s):
    per_conn = {
        "index": conn_index,
        "mode": mode,
        "workload": workload,
        "loss_rate": loss_rate,
        "seed": seed,
        "success": False,
        "errors": [],
        "client": None,
        "server": None,
        "client_rc": None,
        "server_rc": None,
        "timed_out": False,
        "proxy": None,
    }
    server = subprocess.Popen(
        [str(binary), "server", cert, key, mode, workload, str(nreq), str(timeout_ms)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    proxy = None
    client = None
    server_stdout_head = ""
    try:
        # Server prints PORT=<ephemeral> once listening.
        server_port = None
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            ready, _, _ = select.select([server.stdout], [], [], 0.25)
            if ready:
                line = server.stdout.readline()
                if not line:
                    break
                server_stdout_head += line.decode("utf-8", "replace")
                m = re.search(r"PORT=(\d+)", server_stdout_head)
                if m:
                    server_port = int(m.group(1))
                    break
            if server.poll() is not None:
                break
        if server_port is None:
            per_conn["errors"].append("server did not report PORT")
            server_out, server_err, timed_out = _reap(server, 5)
            per_conn["timed_out"] = timed_out or server.poll() is None
            per_conn["server_rc"] = server.returncode
            per_conn["server_stdout"] = server_stdout_head + (server_out or b"").decode("utf-8", "replace")
            per_conn["server_stderr"] = (server_err or b"").decode("utf-8", "replace")
            return per_conn

        proxy = LossProxy(("127.0.0.1", server_port), loss_rate, seed)
        proxy.start()
        client = subprocess.Popen(
            [str(binary), "client", str(proxy.port), ca, mode, workload, str(nreq), str(timeout_ms)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        client_out, client_err, client_timed_out = _reap(client, conn_timeout_s)
        per_conn["client_rc"] = client.returncode
        per_conn["client_stdout"] = client_out
        per_conn["client_stderr"] = client_err
        per_conn["timed_out"] = client_timed_out

        server_grace = max(10.0, timeout_ms / 1000.0 * 3)
        server_out_b, server_err_b, server_timed_out = _reap(server, server_grace)
        per_conn["server_rc"] = server.returncode
        per_conn["server_stdout"] = server_stdout_head + (server_out_b.decode("utf-8", "replace") if isinstance(server_out_b, bytes) else (server_out_b or ""))
        per_conn["server_stderr"] = server_err_b.decode("utf-8", "replace") if isinstance(server_err_b, bytes) else (server_err_b or "")
        per_conn["timed_out"] = per_conn["timed_out"] or server_timed_out
    finally:
        for proc in (client, server):
            if proc is not None and proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
        if proxy is not None:
            per_conn["proxy"] = proxy.stop()

    client_result = parse_result(per_conn.get("client_stdout", ""), "client")
    server_result = parse_result(per_conn.get("server_stdout", ""), "server")
    per_conn["client"] = client_result
    per_conn["server"] = server_result

    def ok(result, rc):
        return (result is not None and parse_int_field(result, "requests_ok") == nreq
                and parse_int_field(result, "header_mismatches") == 0 and rc == 0)

    client_ok = ok(client_result, per_conn["client_rc"])
    server_ok = ok(server_result, per_conn["server_rc"])
    per_conn["success"] = bool(client_ok and server_ok)
    if not per_conn["success"]:
        if client_result is None:
            per_conn["errors"].append("client produced no RESULT line")
        if server_result is None:
            per_conn["errors"].append("server produced no RESULT line")
        if client_result is not None and parse_int_field(client_result, "requests_ok") != nreq:
            per_conn["errors"].append(f"client requests_ok={parse_int_field(client_result, 'requests_ok')} != {nreq}")
        if server_result is not None and parse_int_field(server_result, "requests_ok") != nreq:
            per_conn["errors"].append(f"server requests_ok={parse_int_field(server_result, 'requests_ok')} != {nreq}")
        if per_conn["timed_out"]:
            per_conn["errors"].append("timeout (process killed)")
    # Keep raw logs out of the aggregate report detail; retain short tails
    # only when the connection failed, for diagnosis.
    if per_conn["success"]:
        per_conn.pop("client_stdout", None); per_conn.pop("client_stderr", None)
        per_conn.pop("server_stdout", None); per_conn.pop("server_stderr", None)
    else:
        for key in ("client_stdout", "client_stderr", "server_stdout", "server_stderr"):
            value = per_conn.get(key) or ""
            per_conn[key + "_tail"] = value[-2000:]
            per_conn.pop(key, None)
    # ERROR lines (header mismatches / transport failures) are counted by
    # the caller from the RESULT fields; keep the stage list for humans.
    stages = []
    for text in (per_conn.get("client_stdout_tail", ""), per_conn.get("server_stdout_tail", "")):
        stages.extend(re.findall(r"ERROR stage=(\S+)", text))
    if stages:
        per_conn["error_stages"] = stages
    return per_conn


# ---------------------------------------------------------------------------
# Scenario runner
# ---------------------------------------------------------------------------

def run_scenario(binary, ca, cert, key, mode, workload, loss_rate, args, scenario_seed):
    per_connection = []
    samples_ns = []
    for idx in range(args.connections):
        conn_seed = derived_seed(args.seed, workload, loss_rate, idx)
        entry = run_connection(
            binary, ca, cert, key, mode, workload, loss_rate, conn_seed, idx,
            args.requests_per_connection, args.timeout_ms, args.connection_timeout_s)
        per_connection.append(entry)
        samples_ns.extend(parse_samples(entry.get("client")))
        print(f"  conn {idx + 1}/{args.connections}: "
              f"{'ok' if entry['success'] else 'FAILED'} "
              f"dropped_c2s={entry['proxy']['client_to_server']['packets_dropped'] if entry.get('proxy') else '?'} "
              f"dropped_s2c={entry['proxy']['server_to_client']['packets_dropped'] if entry.get('proxy') else '?'}"
              f"{'; ' + '; '.join(entry['errors']) if entry['errors'] else ''}",
              file=sys.stderr, flush=True)

    succeeded = sum(1 for e in per_connection if e["success"])
    proxy_totals = {"client_to_server": _dir_counters(), "server_to_client": _dir_counters()}
    for entry in per_connection:
        proxy = entry.get("proxy") or {}
        for direction in proxy_totals:
            src = proxy.get(direction) or {}
            dst = proxy_totals[direction]
            for field in ("packets_seen", "packets_forwarded", "packets_dropped",
                          "bytes_seen", "bytes_forwarded", "bytes_dropped",
                          "eligible_packets", "burst_guard_forwards"):
                dst[field] += int(src.get(field, 0))
            for cls, count in (src.get("by_class") or {}).items():
                dst["by_class"][cls] = dst["by_class"].get(cls, 0) + int(count)

    mismatches = 0
    requests_ok_client = 0
    requests_failed_client = 0
    for entry in per_connection:
        for side in ("client", "server"):
            value = parse_int_field(entry.get(side), "header_mismatches")
            if value:
                mismatches += value
        value = parse_int_field(entry.get("client"), "requests_ok")
        if value:
            requests_ok_client += value
        value = parse_int_field(entry.get("client"), "requests_failed")
        if value:
            requests_failed_client += value

    return {
        "mode": mode,
        "workload": workload,
        "loss_rate": loss_rate,
        "seed": scenario_seed,
        "connections_attempted": len(per_connection),
        "connections_succeeded": succeeded,
        "connections_failed": len(per_connection) - succeeded,
        "timeouts": sum(1 for e in per_connection if e.get("timed_out") or
                        any("timed out" in e.get(side + "_" + stream + "_tail", "")
                            for side in ("client", "server") for stream in ("stdout", "stderr"))),
        "requests_ok_client": requests_ok_client,
        "requests_failed_client": requests_failed_client,
        "requests_attempted_client": args.connections * args.requests_per_connection,
        "header_mismatches": mismatches,
        "latency": latency_summary(samples_ns),
        "client_qpack": sum_stats(per_connection, "client"),
        "server_qpack": sum_stats(per_connection, "server"),
        "client_heap_live_count": heap_summary(per_connection, "client"),
        "server_heap_live_count": heap_summary(per_connection, "server"),
        "proxy_totals": proxy_totals,
        "per_connection": per_connection,
    }


def pct_change(dynamic, fixed):
    if fixed is None or dynamic is None or fixed == 0:
        return None
    return (dynamic - fixed) / fixed * 100.0


def build_comparisons(scenarios):
    by_key = {(s["mode"], s["workload"], s["loss_rate"]): s for s in scenarios}
    comparisons = []
    for (mode, workload, loss_rate), scenario in sorted(by_key.items()):
        if mode != "fixed":
            continue
        dynamic = by_key.get(("dynamic", workload, loss_rate))
        if dynamic is None:
            continue
        fixed = scenario
        entry = {
            "workload": workload,
            "loss_rate": loss_rate,
            "fixed": {
                "request_header_bytes": fixed["client_qpack"]["header_bytes"],
                "response_header_bytes": fixed["server_qpack"]["header_bytes"],
                "request_instruction_bytes": fixed["client_qpack"]["instruction_bytes"],
                "response_instruction_bytes": fixed["server_qpack"]["instruction_bytes"],
                "request_references": fixed["client_qpack"]["references"],
                "response_references": fixed["server_qpack"]["references"],
                "latency_p50_ms": fixed["latency"]["p50_ms"],
            },
            "dynamic": {
                "request_header_bytes": dynamic["client_qpack"]["header_bytes"],
                "response_header_bytes": dynamic["server_qpack"]["header_bytes"],
                "request_instruction_bytes": dynamic["client_qpack"]["instruction_bytes"],
                "response_instruction_bytes": dynamic["server_qpack"]["instruction_bytes"],
                "request_references": dynamic["client_qpack"]["references"],
                "response_references": dynamic["server_qpack"]["references"],
                "latency_p50_ms": dynamic["latency"]["p50_ms"],
            },
        }
        entry["delta"] = {
            "request_header_bytes": entry["dynamic"]["request_header_bytes"] - entry["fixed"]["request_header_bytes"],
            "response_header_bytes": entry["dynamic"]["response_header_bytes"] - entry["fixed"]["response_header_bytes"],
            "total_header_bytes": (entry["dynamic"]["request_header_bytes"] + entry["dynamic"]["response_header_bytes"])
                                  - (entry["fixed"]["request_header_bytes"] + entry["fixed"]["response_header_bytes"]),
            "request_header_bytes_pct": pct_change(entry["dynamic"]["request_header_bytes"], entry["fixed"]["request_header_bytes"]),
            "response_header_bytes_pct": pct_change(entry["dynamic"]["response_header_bytes"], entry["fixed"]["response_header_bytes"]),
            "total_instruction_bytes": (entry["dynamic"]["request_instruction_bytes"] + entry["dynamic"]["response_instruction_bytes"])
                                       - (entry["fixed"]["request_instruction_bytes"] + entry["fixed"]["response_instruction_bytes"]),
        }
        for label in ("fixed", "dynamic"):
            data = entry[label]
            data["qpack_bytes"] = sum(data[f"{side}_{kind}_bytes"]
                                      for side in ("request", "response")
                                      for kind in ("header", "instruction"))
        complete = not (fixed["connections_failed"] or dynamic["connections_failed"])
        entry["delta"]["qpack_pct"] = pct_change(
            entry["dynamic"]["qpack_bytes"], entry["fixed"]["qpack_bytes"]) if complete else None
        comparisons.append(entry)
    return comparisons


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def resolve_compiler(given):
    candidates = []
    if given:
        return Path(given).resolve() if os.access(given, os.X_OK) and Path(given).is_file() else None
    env = os.environ.get("SWEAT_COMPILER")
    if env:
        candidates.append(Path(env))
    candidates.append(REPO_ROOT / "build" / "sweat-stage2")
    candidates.append(REPO_ROOT / "build" / "sweat")
    which = shutil.which("sweat")
    if which:
        candidates.append(Path(which))
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate.resolve()
    return None


def fmt_ms(value):
    return "n/a" if value is None else f"{value:.3f}"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Live static-vs-dynamic HTTP/3 QPACK benchmark (std.quic, loopback, loss proxy).")
    parser.add_argument("--compiler", default=None,
                        help="path to the sweat compiler binary (default: $SWEAT_COMPILER or build/sweat-stage2)")
    parser.add_argument("--fixture", default=None,
                        help="benchmark fixture .swt (default: tests/fixtures/http3_bench.swt)")
    parser.add_argument("--connections", type=int, default=10,
                        help="fresh connections per scenario (default: 10)")
    parser.add_argument("--requests-per-connection", type=int, default=8,
                        help=f"sequential requests per connection, 1..{Q_BIDI_LIMIT} (default: 8, the Q_BIDI_LIMIT batch cap)")
    parser.add_argument("--modes", default="fixed,dynamic",
                        help="comma-separated QPACK modes to run (default: fixed,dynamic)")
    parser.add_argument("--workloads", default="safe,highcard",
                        help="comma-separated workloads (default: safe,highcard)")
    parser.add_argument("--loss-rates", default="0,0.05",
                        help="comma-separated post-handshake UDP drop rates (default: 0,0.05)")
    parser.add_argument("--seed", type=int, default=20260701,
                        help="base deterministic proxy seed (default: 20260701)")
    parser.add_argument("--timeout-ms", type=int, default=5000,
                        help="per-operation QUIC/HTTP3 timeout in the fixture (default: 5000)")
    parser.add_argument("--connection-timeout-s", type=float, default=None,
                        help="hard per-connection subprocess deadline (default: scaled from --timeout-ms)")
    parser.add_argument("--quick", action="store_true",
                        help="smoke run: 2 connections x 4 requests per scenario")
    parser.add_argument("--out", default=None, help="also write the JSON report to this path")
    parser.add_argument("--json", action="store_true", help="print only the JSON report to stdout")
    args = parser.parse_args(argv)

    if not (1 <= args.requests_per_connection <= Q_BIDI_LIMIT):
        parser.error(f"--requests-per-connection must be within 1..{Q_BIDI_LIMIT} (Q_BIDI_LIMIT)")
    if args.connections < 1:
        parser.error("--connections must be >= 1")
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    workloads = [w.strip() for w in args.workloads.split(",") if w.strip()]
    for mode in modes:
        if mode not in ("fixed", "dynamic"):
            parser.error(f"unknown mode {mode!r} (expected fixed|dynamic)")
    for workload in workloads:
        if workload not in ("safe", "highcard"):
            parser.error(f"unknown workload {workload!r} (expected safe|highcard)")
    try:
        loss_rates = [float(x) for x in args.loss_rates.split(",") if x.strip()]
    except ValueError:
        parser.error("--loss-rates must be comma-separated numbers")
    for rate in loss_rates:
        if not (0.0 <= rate < 1.0):
            parser.error(f"loss rate {rate} out of range [0, 1)")
    if not modes or not workloads or not loss_rates:
        parser.error("supply at least one mode, workload and loss rate")
    if not 1 <= args.timeout_ms <= 4294967295:
        parser.error("--timeout-ms must be a positive U32")
    if args.connection_timeout_s is not None and not 0 < args.connection_timeout_s < float("inf"):
        parser.error("--connection-timeout-s must be finite and positive")
    if args.quick:
        args.connections = 2
        args.requests_per_connection = min(args.requests_per_connection, 4)
    if args.connection_timeout_s is None:
        args.connection_timeout_s = max(30.0, (args.timeout_ms / 1000.0) * (args.requests_per_connection + 4))

    compiler = resolve_compiler(args.compiler)
    fixture = Path(args.fixture).resolve() if args.fixture else (HERE / "fixtures" / "http3_bench.swt")
    if compiler is None:
        print("error: no usable compiler; pass --compiler PATH", file=sys.stderr)
        return 2
    if not fixture.is_file():
        print(f"error: fixture not found: {fixture}", file=sys.stderr)
        return 2

    report = {
        "schema_version": 1,
        "tool": "bench_http3",
        "config": {
            "connections_per_scenario": args.connections,
            "requests_per_connection": args.requests_per_connection,
            "q_bidi_limit": Q_BIDI_LIMIT,
            "modes": modes,
            "workloads": workloads,
            "loss_rates": loss_rates,
            "loss_applies_to": "short-header (1-RTT) packets only; handshake/long-header packets always forwarded",
            "max_consecutive_drops_per_direction": 2,
            "seed": args.seed,
            "timeout_ms": args.timeout_ms,
            "connection_timeout_s": args.connection_timeout_s,
        },
        "compiler": str(compiler),
        "fixture": str(fixture),
        "environment": {"python": sys.version.split()[0], "platform": sys.platform},
        "build": None,
        "scenarios": [],
        "comparisons": [],
    }

    exit_code = 0
    with tempfile.TemporaryDirectory(prefix="h3bench-") as td:
        binary = Path(td) / "http3_bench"
        build = subprocess.run(
            [str(compiler), "build", str(fixture), "--no-cache", "-o", str(binary)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=600)
        report["build"] = {"returncode": build.returncode, "stdout_tail": build.stdout[-2000:],
                           "stderr_tail": build.stderr[-2000:]}
        if build.returncode != 0 or not binary.is_file():
            print(f"error: fixture build failed (rc={build.returncode})", file=sys.stderr)
            print(build.stdout[-4000:]); print(build.stderr[-4000:], file=sys.stderr)
            exit_code = 2
        else:
            try:
                ca, cert, key = make_certs(td)
            except Exception as exc:  # infrastructure error, not benchmark data
                print(f"error: certificate generation failed: {exc}", file=sys.stderr)
                report["certificates_error"] = str(exc)
                exit_code = 2
                ca = cert = key = None
            if exit_code == 0:
                for mode in modes:
                    for workload in workloads:
                        for loss_rate in loss_rates:
                            scenario_seed = derived_seed(args.seed, workload, loss_rate)
                            print(f"scenario mode={mode} workload={workload} loss={loss_rate} seed={scenario_seed}",
                                  file=sys.stderr, flush=True)
                            scenario = run_scenario(binary, ca, cert, key, mode, workload, loss_rate, args, scenario_seed)
                            report["scenarios"].append(scenario)
                            if scenario["header_mismatches"] > 0:
                                exit_code = 1
                            if loss_rate == 0 and scenario["connections_failed"]:
                                exit_code = 1
                report["comparisons"] = build_comparisons(report["scenarios"])

    if not args.json:
        for s in report["scenarios"]:
            lat = s["latency"]
            print(
                f"mode={s['mode']:<7} workload={s['workload']:<9} loss={s['loss_rate']:<5} "
                f"conns={s['connections_succeeded']}/{s['connections_attempted']} "
                f"req_ok={s['requests_ok_client']}/{s['requests_attempted_client']} "
                f"timeouts={s['timeouts']} mismatches={s['header_mismatches']} "
                f"dropped_c2s={s['proxy_totals']['client_to_server']['packets_dropped']} "
                f"dropped_s2c={s['proxy_totals']['server_to_client']['packets_dropped']} "
                f"req_header_bytes={s['client_qpack']['header_bytes']} "
                f"resp_header_bytes={s['server_qpack']['header_bytes']} "
                f"req_instr_bytes={s['client_qpack']['instruction_bytes']} "
                f"resp_instr_bytes={s['server_qpack']['instruction_bytes']} "
                f"lat_samples={lat['samples']} lat_p50_ms={fmt_ms(lat['p50_ms'])} "
                f"lat_p95_ms={fmt_ms(lat['p95_ms'])} lat_p99_ms={fmt_ms(lat['p99_ms'])}")
        for c in report["comparisons"]:
            d = c["delta"]
            print(
                f"compare workload={c['workload']} loss={c['loss_rate']}: "
                f"dynamic-vs-fixed request_header_bytes={c['dynamic']['request_header_bytes']} vs "
                f"{c['fixed']['request_header_bytes']} ({fmt_ms(d['request_header_bytes_pct'])}%), "
                f"response_header_bytes={c['dynamic']['response_header_bytes']} vs "
                f"{c['fixed']['response_header_bytes']} ({fmt_ms(d['response_header_bytes_pct'])}%), "
                f"total_header_delta={d['total_header_bytes']} total_instruction_delta={d['total_instruction_bytes']} "
                f"net_qpack_change={fmt_ms(d['qpack_pct'])}%")
    else:
        print(json.dumps(report, indent=2, sort_keys=True))

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
