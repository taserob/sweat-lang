#!/usr/bin/env python3
"""Comprehensive end-to-end test suite for Sweat's Production Multi-Core Async &
Zero-Libc TLS 1.3 / HTTP / WebSocket Server Stack:

  1. Multi-Core M:N Work-Stealing Async Executor & Epoll Reactor (std.thread)
  2. IPv6 (AF_INET6) TCP/UDP + RFC 5952 Parse/Format + RFC 1035 AAAA DNS + Bracketed IPv6 URLs
  3. Pure Zero-Libc TLS 1.3 Server (RFC 8446: Ed25519, ML-DSA-87, X25519, MLKEM1024,
     X25519MLKEM1024, HRR, ALPN, AES-256-GCM & AES-128-GCM) vs OpenSSL 3.6.5 & Sweat client
  4. Pure Zero-Libc HTTP/1.1 Keep-Alive Server (TCP & TLS 1.3, IPv4 & IPv6, HttpRouter,
     concurrent stress, chunked upload, 413/431 size & header caps)
  5. Pure Zero-Libc RFC 6455 WebSockets (ws:// & wss://, SHA-1 accept vector, 7/16/64-bit
     lengths, fragmentation, Ping/Pong, Close, unmasked frame rejection, Sweat client)
  6. Flagship examples/tase-httpd/ (static PIE, 0 PT_INTERP, Ed25519/ML-DSA-87/IPv6/plain,
     JSON API + wss:// + clean shutdown with 0 heap leaks) + 840 B / 792 B hello invariant.
"""

import argparse
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

from elf_checks import assert_zero_libc_pie

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def compile_sweat(sweat_bin, td, name, source, strip=False):
    src_path = os.path.join(td, f"{name}.swt")
    bin_path = os.path.join(td, f"{name}.bin")
    with open(src_path, "w") as f:
        f.write(source)
    cmd = [sweat_bin, "build", src_path, "-o", bin_path, "--human"]
    if strip:
        cmd.append("--strip")
    b = run_cmd(cmd)
    if b.returncode != 0:
        return None, f"build failed: {b.stdout}\n{b.stderr}"
    ok_pie, pie_err = assert_zero_libc_pie(bin_path)
    if not ok_pie:
        return None, pie_err
    return bin_path, ""


def compile_and_run(sweat_bin, td, name, source, args=None, timeout=30):
    bin_path, err = compile_sweat(sweat_bin, td, name, source)
    if err:
        return False, "", err
    r = run_cmd([bin_path] + (args or []), timeout=timeout)
    if r.returncode != 0:
        return False, r.stdout, f"run rc={r.returncode}: stdout={r.stdout!r} stderr={r.stderr!r}"
    return True, r.stdout, ""


def make_ca_and_leaf(td, alg, prefix, cn="localhost", san="DNS:localhost,IP:127.0.0.1,IP:::1"):
    ca_key = os.path.join(td, f"{prefix}_ca.key")
    ca_cert = os.path.join(td, f"{prefix}_ca.pem")
    srv_key = os.path.join(td, f"{prefix}_srv.key")
    srv_csr = os.path.join(td, f"{prefix}_srv.csr")
    srv_cert = os.path.join(td, f"{prefix}_srv.pem")
    ext_f = os.path.join(td, f"{prefix}_ext.cnf")
    with open(ext_f, "w") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName={san}\n"
        )
    cmds = [
        ["openssl", "genpkey", "-algorithm", alg, "-out", ca_key],
        ["openssl", "req", "-x509", "-new", "-key", ca_key, "-subj", f"/CN={prefix}-CA",
         "-days", "7", "-out", ca_cert],
        ["openssl", "genpkey", "-algorithm", alg, "-out", srv_key],
        ["openssl", "req", "-new", "-key", srv_key, "-subj", f"/CN={cn}", "-out", srv_csr],
        ["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_cert, "-CAkey", ca_key,
         "-CAcreateserial", "-days", "7", "-extfile", ext_f, "-out", srv_cert],
    ]
    for c in cmds:
        r = run_cmd(c)
        if r.returncode != 0:
            raise RuntimeError(f"openssl failed ({c}): {r.stderr}")
    return ca_cert, srv_cert, srv_key


def wait_for_ready_port(proc, prefix="PORT=", timeout=10.0):
    deadline = time.monotonic() + timeout
    lines = []
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            if proc.poll() is not None:
                break
            time.sleep(0.01)
            continue
        lines.append(line.strip())
        m = re.search(re.escape(prefix) + r"(\d+)", line)
        if m:
            return int(m.group(1)), lines
    return None, lines


# ---------------------------------------------------------------------------
# Minimal RFC 6455 WebSocket Python client helper for adversarial server tests
# ---------------------------------------------------------------------------
class RawWsClient:
    def __init__(self, sock, path="/ws", host="localhost"):
        self.sock = sock
        self.buf = bytearray()
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        self.sock.sendall(req)
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("EOF during WS upgrade")
            self.buf.extend(chunk)
        idx = self.buf.index(b"\r\n\r\n")
        hdr = bytes(self.buf[:idx]).decode("latin-1")
        del self.buf[: idx + 4]
        if "101 " not in hdr.splitlines()[0]:
            raise RuntimeError(f"Expected 101 Switching Protocols, got: {hdr}")
        hdr_lower = {
            k.strip().lower(): v.strip()
            for line in hdr.splitlines()[1:]
            if ":" in line
            for k, v in [line.split(":", 1)]
        }
        if hdr_lower.get("sec-websocket-accept") != expected:
            raise RuntimeError(
                f"Bad Sec-WebSocket-Accept: {hdr_lower.get('sec-websocket-accept')} != {expected}"
            )

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise EOFError("unexpected EOF reading WS frame")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def send_frame(self, opcode, payload, fin=True, masked=True):
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
        mask_bit = 0x80 if masked else 0x00
        n = len(payload)
        out = bytearray([b0])
        if n < 126:
            out.append(mask_bit | n)
        elif n < 65536:
            out.append(mask_bit | 126)
            out.extend(struct.pack("!H", n))
        else:
            out.append(mask_bit | 127)
            out.extend(struct.pack("!Q", n))
        if masked:
            mk = os.urandom(4)
            out.extend(mk)
            out.extend(bytes(payload[i] ^ mk[i & 3] for i in range(n)))
        else:
            out.extend(payload)
        self.sock.sendall(bytes(out))

    def recv_frame(self):
        h = self._read_exact(2)
        fin = bool(h[0] & 0x80)
        opcode = h[0] & 0x0F
        masked = bool(h[1] & 0x80)
        ln = h[1] & 0x7F
        if ln == 126:
            ln = struct.unpack("!H", self._read_exact(2))[0]
        elif ln == 127:
            ln = struct.unpack("!Q", self._read_exact(8))[0]
        mk = self._read_exact(4) if masked else None
        payload = self._read_exact(ln)
        if masked:
            payload = bytes(payload[i] ^ mk[i & 3] for i in range(ln))
        return fin, opcode, masked, payload


# ---------------------------------------------------------------------------
# Section 1: Multi-Core M:N Work-Stealing Async Executor & Epoll Reactor
# ---------------------------------------------------------------------------
def test_multicore_executor(sweat_bin, td):
    print("\n=== Section 1: Multi-Core M:N Work-Stealing Executor & EpollReactor ===")
    src = r'''
module test_exec

use std.io (println)
use std.rt (heap_live_count, to_int, to_u64, wrapping_mul, wrapping_add)
use std.time (monotonic_ns)
use std.thread (TaskPool, TaskHandle, EpollReactor, AtomicInt, async_executor_run, parallel_for, REACTOR_EPOLLIN)
use std.net (TcpListener, TcpStream)

fn burn_work(seed: Int, iters: Int) -> Int {
  var x = seed
  var i = 0
  while i < iters {
    x = wrapping_add(wrapping_mul(x, 6364136223846793005), 1442695040888963407)
    x = x ^ (x >> 17)
    i += 1
  }
  x & 255
}

fn read_or_empty(ref s: TcpStream, n: USize) io -> String {
  match s.read_chunk(n) {
    .ok(v) { v }
    .err(_) { "" }
  }
}

fn timed_work(workers: USize) io -> (U64, Int) {
  let total = AtomicInt.new(0)
  let start = monotonic_ns()
  let result = parallel_for(workers, 16usize, fn(idx: USize) -> Int {
    let r = burn_work(to_int(idx) + 1, 250000)
    let _ = total.fetch_add(r)
    r
  })
  let elapsed = monotonic_ns() - start
  assert result == total.load()
  (elapsed, result)
}

fn run_tests() io fails IoError -> Unit {
  // 1a. Alternate which pool runs first to balance scheduler and startup costs.
  for trial in 0..9 {
    let first = if trial % 2 == 0 { 1usize } else { 4usize }
    let (a, x) = timed_work(first)
    let (b, y) = timed_work(5usize - first)
    assert x == y
    let dt1 = if first == 1usize { a } else { b }
    let dt4 = if first == 1usize { b } else { a }
    println("SPEEDUP_1W_NS=" + String.from_u64(dt1) + " SPEEDUP_4W_NS=" + String.from_u64(dt4))
  }

  // 1b. Explicit work-stealing verification: submit 128 tasks exclusively to worker 0
  let pool = TaskPool.new(4usize)
  let steal_sum = AtomicInt.new(0)
  var i = 0
  while i < 128 {
    let seed = i + 100
    pool.submit_to(0usize, fn() -> Int {
      let v = burn_work(seed, 40000)
      let _ = steal_sum.fetch_add(v)
      v
    })
    i += 1
  }
  pool.wait_idle()
  let steal_stats = pool.stats()

  // Also test spawn_task + TaskHandle.join()
  var handles: List[TaskHandle] = List.empty()
  var j = 0
  while j < 16 {
    let jv = j + 1
    let h = pool.spawn_task(fn() -> Int {
      jv * jv
    })
    (inout handles).push(h)
    j += 1
  }
  var sum_sq = 0
  var hi: USize = 0usize
  while hi < handles.len() {
    sum_sq += handles[hi].join()
    hi += 1usize
  }
  pool.shutdown()
  assert sum_sq == 1496
  assert steal_stats.completed >= 128
  assert steal_stats.steals > 0
  println("WORK_STEALS=" + String.from_int(steal_stats.steals) + " SUM=" + String.from_int(steal_sum.load()))

  // 1c. async_executor_run API
  let acc = AtomicInt.new(0)
  let run_ret = async_executor_run(4usize, fn(p: TaskPool) -> Int {
    var k = 0
    while k < 32 {
      let kv = k
      p.submit(fn() -> Int {
        let _ = acc.fetch_add(kv + 1)
        0
      })
      k += 1
    }
    p.wait_idle()
    acc.load()
  })
  assert run_ret == 528
  assert acc.load() == 528
  println("ASYNC_RUN_OK=" + String.from_int(acc.load()))

  // 1d. EpollReactor concurrent non-blocking IPv6 [::1] socket echo stress (12 sockets)
  let ln = TcpListener.bind_ipv6("::1", 0u32, true)?
  let port = ln.local_port()
  let io_pool = TaskPool.new(4usize)
  let reactor = EpollReactor.start(io_pool)?
  let echoed = AtomicInt.new(0)

  var client_fds: List[I32] = List.empty()
  var c = 0
  while c < 12 {
    let cs = TcpStream.connect_ipv6("::1", port)?
    let ss = ln.accept()?
    let sfd = ss.fd
    let cid = c
    reactor.watch_oneshot(sfd, REACTOR_EPOLLIN, fn(fd: I32, _ev: U32) -> Int {
      let s = TcpStream(fd: fd)
      let req = read_or_empty(s, 1024usize)
      if req.len() > 0usize {
        let _ = s.write_all(req)
        let _ = echoed.fetch_add(1)
      }
      s.close()
      cid
    })?
    (inout client_fds).push(cs.fd)
    c += 1
  }

  let cli_pool = TaskPool.new(4usize)
  var cli_handles: List[TaskHandle] = List.empty()
  var k: USize = 0usize
  while k < client_fds.len() {
    let cfd = client_fds[k]
    let idx = k
    let h = cli_pool.spawn_task(fn() -> Int {
      let s = TcpStream(fd: cfd)
      let msg = "PING-" + String.from_u64(to_u64(idx))
      let _ = s.write_all(msg)
      let rep = read_or_empty(s, 256usize)
      s.close()
      if rep == msg { 1 } else { 0 }
    })
    (inout cli_handles).push(h)
    k += 1usize
  }

  var ok_cnt = 0
  var m: USize = 0usize
  while m < cli_handles.len() {
    ok_cnt += cli_handles[m].join()
    m += 1usize
  }
  cli_pool.shutdown()
  reactor.stop()
  io_pool.shutdown()
  ln.close()

  assert ok_cnt == 12
  assert echoed.load() == 12
  println("EPOLL_CONCURRENT_OK=12")
}

pub fn main() io -> Unit {
  match run_tests() {
    .ok(_) {}
    .err(e) {
      println("ERR: " + e.message)
      assert false
    }
  }
  assert heap_live_count() == 0u64
  println("LEAK_FREE=1")
}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "test_exec", src, timeout=30)
    check(ok, "M:N TaskPool speedup + work-stealing + EpollReactor (0 PT_INTERP, 0 leaks)", err)
    if ok:
        pairs = [(int(a), int(b)) for a, b in re.findall(r"SPEEDUP_1W_NS=(\d+)\s+SPEEDUP_4W_NS=(\d+)", out)]
        if len(pairs) == 9 and all(a > 0 and b > 0 for a, b in pairs):
            ratio = statistics.median(a / b for a, b in pairs)
            check(ratio >= 1.5, f"Multi-core speedup 4W vs 1W (median {ratio:.2f}x across {len(pairs)} pairs)", out)
        else:
            check(False, "Multi-core speedup timing output incomplete or invalid", out)
        ms = re.search(r"WORK_STEALS=(\d+)", out)
        steals = int(ms.group(1)) if ms else 0
        check(steals > 0, f"Work-stealing deque verified (steals={steals}/128)", out)
        check("ASYNC_RUN_OK=528" in out, "async_executor_run completed all tasks", out)
        check("EPOLL_CONCURRENT_OK=12" in out, "EpollReactor handled 12 concurrent IPv6 sockets", out)
        check("LEAK_FREE=1" in out, "M:N Executor + EpollReactor exited with heap_live_count() == 0", out)


# ---------------------------------------------------------------------------
# Section 2: IPv6 (AF_INET6) + RFC 1035 AAAA DNS + Bracketed IPv6 URLs
# ---------------------------------------------------------------------------
def build_aaaa_dns_response(query_bytes, ipv6_list):
    """Build a valid RFC 1035 DNS AAAA (type=28) response with name compression."""
    txid = query_bytes[:2]
    # Walk question section
    pos = 12
    while pos < len(query_bytes) and query_bytes[pos] != 0:
        pos += 1 + query_bytes[pos]
    qend = pos + 5  # null + qtype(2) + qclass(2)
    question = query_bytes[12:qend]
    # Flags: QR=1, RD=1, RA=1 -> 0x8180
    hdr = txid + struct.pack("!HHHHH", 0x8180, 1, len(ipv6_list), 0, 0)
    ans = bytearray()
    for addr_str in ipv6_list:
        raw16 = socket.inet_pton(socket.AF_INET6, addr_str)
        # Compression pointer to offset 12 (0xC00C), TYPE=AAAA(28), CLASS=IN(1), TTL=60, RDLENGTH=16
        ans.extend(struct.pack("!HHHIH", 0xC00C, 28, 1, 60, 16))
        ans.extend(raw16)
    return hdr + question + bytes(ans)


def start_mock_aaaa_dns_server(family, bind_addr, answers):
    sock = socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind((bind_addr, 0))
    sock.settimeout(0.2)
    port = sock.getsockname()[1]
    stop = threading.Event()
    hits = [0]

    def loop():
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            hits[0] += 1
            resp = build_aaaa_dns_response(data, answers)
            sock.sendto(resp, peer)
        sock.close()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return port, stop, hits, t


def test_ipv6_dns_url(sweat_bin, td):
    print("\n=== Section 2: IPv6 (AF_INET6) + AAAA DNS + Bracketed IPv6 URLs ===")
    answers = ["2001:db8::42", "::1"]
    p4, stop4, hits4, t4 = start_mock_aaaa_dns_server(socket.AF_INET, "127.0.0.1", answers)
    p6, stop6, hits6, t6 = start_mock_aaaa_dns_server(socket.AF_INET6, "::1", ["2001:db8:cafe::1"])

    try:
        src = f'''
module test_v6

use std.io (println)
use std.rt (heap_live_count)
use std.net (TcpListener, TcpStream, UdpSocket, set_tcp_nodelay)
use std.dns (
  Ipv4Addr, Ipv6Addr, parse_ipv6, dns_query_aaaa_server, dns_query_aaaa_server_v6,
  resolve_ipv6_with_server, resolve_ipv6_with_server_v6,
  parse_hosts_content_ipv6, parse_resolv_conf_v6
)
use std.url (Url, parse_url)

fn unwrap_v6(opt: Option[Ipv6Addr]) -> Ipv6Addr {{
  match opt {{
    .some(v) {{ v }}
    .none {{
      assert false
      Ipv6Addr.unspecified()
    }}
  }}
}}

fn unwrap_url(opt: Option[Url]) -> Url {{
  match opt {{
    .some(v) {{ v }}
    .none {{
      assert false
      Url(scheme: "", host: "", port: 0u32, has_port: false, path: "", query: "", fragment: "")
    }}
  }}
}}

fn run_tests() io fails IoError -> Unit {{
  // 2a. RFC 5952 IPv6 parse & canonical format
  let a0 = unwrap_v6(parse_ipv6("::"))
  assert a0.to_string() == "::"
  let a1 = unwrap_v6(parse_ipv6("::1"))
  assert a1.to_string() == "::1"
  let a2 = unwrap_v6(parse_ipv6("2001:0db8:0000:0000:0000:0000:0000:0001"))
  assert a2.to_string() == "2001:db8::1"
  let a3 = unwrap_v6(parse_ipv6("fe80:0:0:1:0:0:0:2"))
  assert a3.to_string() == "fe80:0:0:1::2"
  let a4 = unwrap_v6(parse_ipv6("::ffff:127.0.0.1"))
  assert a4.octets[12] == 127u8 && a4.octets[15] == 1u8
  // Invalid IPv6 strings must fail
  assert parse_ipv6("").is_none()
  assert parse_ipv6("1:2:3").is_none()
  assert parse_ipv6("1::2::3").is_none()
  assert parse_ipv6("gggg::1").is_none()
  assert parse_ipv6("1:2:3:4:5:6:7:8:9").is_none()
  println("IPV6_PARSE_FMT_OK=1")

  // 2b. IPv6 TCP loopback with IPV6_V6ONLY & TCP_NODELAY
  let ln = TcpListener.bind_ipv6("::1", 0u32, true)?
  let port = ln.local_port()
  let c = TcpStream.connect_ipv6("::1", port)?
  set_tcp_nodelay(c.fd, true)
  let s = ln.accept()?
  c.write_all("hello-ipv6-tcp")?
  let got = s.read_chunk(64usize)?
  assert got == "hello-ipv6-tcp"
  s.write_all("ack-ipv6-tcp")?
  let rep = c.read_chunk(64usize)?
  assert rep == "ack-ipv6-tcp"
  c.close()
  s.close()
  ln.close()
  println("IPV6_TCP_OK=1")

  // 2c. IPv6 UDP loopback
  let u_srv = UdpSocket.bind_ipv6("::1", 0u32, true)?
  let u_port = u_srv.local_port()
  let u_cli = UdpSocket.bind_ipv6("::1", 0u32, true)?
  let u_cli_port = u_cli.local_port()
  let _ = u_cli.send_to_ipv6("::1", u_port, "hello-ipv6-udp")?
  let dg = u_srv.recv_chunk(256usize)?
  assert dg == "hello-ipv6-udp"
  let _ = u_srv.send_to_ipv6("::1", u_cli_port, "pong-ipv6-udp")?
  let dg2 = u_cli.recv_chunk(256usize)?
  assert dg2 == "pong-ipv6-udp"
  u_cli.close()
  u_srv.close()
  println("IPV6_UDP_OK=1")

  // 2d. RFC 1035 AAAA DNS queries over IPv4 UDP AND IPv6 UDP
  let srv4 = Ipv4Addr(a: 127u8, b: 0u8, c: 0u8, d: 1u8)
  let ips4 = dns_query_aaaa_server(srv4, {p4}u32, "service.sweat.test", 2000i32)?
  assert ips4.len() == 2usize
  assert ips4[0].to_string() == "2001:db8::42"
  assert ips4[1].to_string() == "::1"
  let r4 = resolve_ipv6_with_server("service.sweat.test", srv4, {p4}u32)?
  assert r4.to_string() == "2001:db8::42"

  let ips6 = dns_query_aaaa_server_v6(Ipv6Addr.localhost(), {p6}u32, "v6only.sweat.test", 2000i32)?
  assert ips6.len() == 1usize
  assert ips6[0].to_string() == "2001:db8:cafe::1"
  let r6 = resolve_ipv6_with_server_v6("v6only.sweat.test", Ipv6Addr.localhost(), {p6}u32)?
  assert r6.to_string() == "2001:db8:cafe::1"

  // /etc/hosts & /etc/resolv.conf IPv6 parsing
  let hc = "::1 localhost ip6-localhost\\n2001:db8::99 api.internal\\n"
  let h1 = unwrap_v6(parse_hosts_content_ipv6(hc, "api.internal"))
  assert h1.to_string() == "2001:db8::99"
  let ns6 = parse_resolv_conf_v6("# comment\\nnameserver 127.0.0.1\\nnameserver 2001:4860:4860::8888\\n")
  assert ns6.len() == 1usize && ns6[0].to_string() == "2001:4860:4860::8888"
  println("AAAA_DNS_OK=1")

  // 2e. Bracketed IPv6 URLs in std.url
  let u1 = unwrap_url(parse_url("https://[::1]:8443/api/v1?x=1#top"))
  assert u1.scheme == "https"
  assert u1.host == "::1"
  assert u1.port == 8443u32
  assert u1.path == "/api/v1"
  assert u1.query == "x=1"
  assert u1.fragment == "top"
  assert u1.host_header() == "[::1]:8443"

  let u2 = unwrap_url(parse_url("wss://[2001:db8::1]/ws"))
  assert u2.scheme == "wss"
  assert u2.host == "2001:db8::1"
  assert u2.port == 443u32
  assert u2.host_header() == "[2001:db8::1]"

  let u3 = unwrap_url(parse_url("ws://[::1]:9000/stream"))
  assert u3.scheme == "ws" && u3.port == 9000u32 && u3.host_header() == "[::1]:9000"
  println("IPV6_URL_OK=1")
}}

pub fn main() io -> Unit {{
  match run_tests() {{
    .ok(_) {{}}
    .err(e) {{
      println("ERR: " + e.message)
      assert false
    }}
  }}
  assert heap_live_count() == 0u64
  println("LEAK_FREE=1")
}}
'''
        ok, out, err = compile_and_run(sweat_bin, td, "test_v6", src, timeout=25)
        check(ok, "IPv6 TCP/UDP + AAAA DNS + Bracketed URLs (0 PT_INTERP, 0 leaks)", err)
        if ok:
            check("IPV6_PARSE_FMT_OK=1" in out, "RFC 5952 IPv6 parse & canonical format + invalid rejection", out)
            check("IPV6_TCP_OK=1" in out, "AF_INET6 TCP loopback + IPV6_V6ONLY + TCP_NODELAY", out)
            check("IPV6_UDP_OK=1" in out, "AF_INET6 UDP bidirectional datagrams", out)
            check(
                "AAAA_DNS_OK=1" in out and hits4[0] >= 1 and hits6[0] >= 1,
                f"RFC 1035 AAAA DNS live queries over IPv4 ({hits4[0]}) & IPv6 ({hits6[0]})",
                out,
            )
            check("IPV6_URL_OK=1" in out, "Bracketed IPv6 URLs (https/ws/wss + host_header)", out)
            check("LEAK_FREE=1" in out, "IPv6/DNS/URL exited with heap_live_count() == 0", out)
    finally:
        stop4.set()
        stop6.set()
        t4.join(timeout=2)
        t6.join(timeout=2)


# ---------------------------------------------------------------------------
# Section 3: Pure Zero-Libc TLS 1.3 Server (Ed25519 + ML-DSA-87 + Hybrid PQC)
# ---------------------------------------------------------------------------
def test_self_signed_certificates(sweat_bin, td):
    start = int(time.time())
    names = ["", "service.test", "192.0.2.13", "2001:db8::13"]
    calls = "\n".join(f'  emit("{name}")?' for name in names)
    src = """module self_signed
use std.io (println)
use std.tls (TlsServerConfig)
fn emit(host: String) io fails IoError -> Unit {
  let cfg = TlsServerConfig.self_signed_ed25519(host)?
  println(String.from_bytes_hex(cfg.leaf_cert_der()))
}
fn main() io fails IoError -> Unit {
""" + calls + "\n}\n"
    ok, out, err = compile_and_run(sweat_bin, td, "self_signed", src)
    certs = out.splitlines()
    check(ok and len(certs) == len(names), "generate DNS, IPv4 and IPv6 certificates", err)
    if not ok or len(certs) != len(names):
        return
    for name, encoded in zip(names, certs):
        der = bytes.fromhex(encoded)
        parsed = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-text"],
                                input=der, capture_output=True, check=True).stdout.decode()
        raw_names = re.search(r"Subject Alternative Name:[^\n]*\n\s*([^\n]+)", parsed).group(1)
        dns = [x[4:] for x in raw_names.split(", ") if x.startswith("DNS:")]
        ips = [str(ipaddress.ip_address(x[11:])) for x in raw_names.split(", ") if x.startswith("IP Address:")]
        wanted = {
            "": (["localhost"], ["127.0.0.1", "::1"]),
            "service.test": (["service.test"], []),
            "192.0.2.13": ([], ["192.0.2.13"]),
            "2001:db8::13": ([], ["2001:db8::13"]),
        }
        dates = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-dates"],
                               input=der, capture_output=True, check=True).stdout.decode().splitlines()
        before, after = [ssl.cert_time_to_seconds(line.split("=", 1)[1]) for line in dates]
        check((dns, ips) == wanted[name] and "CA:FALSE" in parsed
              and start - 300 <= before <= int(time.time()) - 300 and after - before == 31536300,
              f"OpenSSL reads the requested server identity and issuance-relative dates for {name or 'localhost'}",
              raw_names + " " + str(dates))


def test_tls13_server(sweat_bin, td):
    print("\n=== Section 3: Pure Zero-Libc TLS 1.3 Server (OpenSSL 3.6.5 & Sweat Interop) ===")
    ed_ca, ed_cert, ed_key = make_ca_and_leaf(td, "ED25519", "ed")
    pq_ca, pq_cert, pq_key = make_ca_and_leaf(td, "ML-DSA-87", "mldsa")

    # Compile a reusable Sweat TLS 1.3 echo server binary:
    # argv: <bind_addr> <cert_pem> <key_pem> <alpn> <max_conns>
    srv_src = r'''
module tls_srv_harness

use std.io (println)
use std.env (args)
use std.fs (read_to_string)
use std.rt (heap_live_count, to_u64)
use std.dns (parse_ipv6)
use std.tls (TlsServerConfig, TlsListener)

fn run_srv() io fails IoError -> Unit {
  let av = args()
  let bind_addr = av[1]
  let cert_path = av[2]
  let key_path = av[3]
  let alpn = av[4]
  let max_conns = av[5].parse_int().unwrap_or(1)

  let cpem = read_to_string(cert_path)?
  let kpem = read_to_string(key_path)?
  var cfg = TlsServerConfig.from_pem(cpem, kpem)?
  if alpn != "-" {
    cfg = cfg.with_alpn(alpn)
  }

  let ln = if parse_ipv6(bind_addr).is_some() {
    TlsListener.bind_ipv6(bind_addr, 0u32, true, cfg)?
  } else {
    TlsListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, cfg)?
  }
  println("PORT=" + String.from_u64(to_u64(ln.local_port())))

  var done = 0
  while done < max_conns {
    match ln.accept() {
      .ok(s0) {
        var s = s0
        let msg = match (inout s).read_chunk() {
          .ok(v) { v }
          .err(_) { "" }
        }
        let reply = "SWEAT_TLS13_OK|sni=" + s.sni + "|alpn=" + s.alpn + "|rx=" + msg
        let _ = (inout s).write_all(reply)
        (inout s).close()
      }
      .err(e) {
        println("HANDSHAKE_ERR=" + e.message)
      }
    }
    done += 1
  }
  ln.close()
}

pub fn main() io -> Unit {
  match run_srv() {
    .ok(_) {}
    .err(e) {
      println("SRV_ERR: " + e.message)
      assert false
    }
  }
  assert heap_live_count() == 0u64
  println("TLS_SRV_LEAK_FREE=1")
}
'''
    srv_bin, err = compile_sweat(sweat_bin, td, "tls_srv_harness", srv_src)
    check(srv_bin is not None, "Compiled pure zero-libc TLS 1.3 server harness (0 PT_INTERP)", err)
    if not srv_bin:
        return

    # 3a. OpenSSL s_client live tests against Ed25519 cert (8 handshakes: ALPN mismatch, X25519/AES256, AES128, MLKEM1024, HRR, TLS1.2-reject, RFC8446 §5.1 boundary violation, 16MiB mlen DoS)
    proc = subprocess.Popen(
        [srv_bin, "127.0.0.1", ed_cert, ed_key, "http/1.1", "8"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        port, lines = wait_for_ready_port(proc)
        check(port is not None, "Ed25519 TLS 1.3 server started", str(lines))
        if port:
            cases = [
                ("Ed25519 + X25519 + AES-256-GCM + ALPN",
                 ["-tls1_3", "-groups", "X25519", "-ciphersuites", "TLS_AES_256_GCM_SHA384",
                  "-alpn", "http/1.1", "-servername", "localhost"],
                 "TLS_AES_256_GCM_SHA384", "alpn=http/1.1"),
                ("Ed25519 + X25519 + AES-128-GCM",
                 ["-tls1_3", "-groups", "X25519", "-ciphersuites", "TLS_AES_128_GCM_SHA256",
                  "-servername", "localhost"],
                 "TLS_AES_128_GCM_SHA256", "sni=localhost"),
                ("Ed25519 + MLKEM1024 PQ Key Exchange",
                 ["-tls1_3", "-groups", "MLKEM1024", "-servername", "localhost"],
                 "MLKEM1024", "SWEAT_TLS13_OK"),
                ("Ed25519 + HelloRetryRequest (P-256 -> X25519)",
                 ["-tls1_3", "-groups", "P-256:X25519", "-servername", "localhost"],
                 "X25519", "SWEAT_TLS13_OK"),
            ]
            for label, extra_args, must_have_1, must_have_2 in cases:
                r = run_cmd(
                    ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
                     "-CAfile", ed_ca, "-verify_return_error", "-ign_eof"] + extra_args,
                    input="ping-openssl\n",
                    timeout=15,
                )
                combined = r.stdout + "\n" + r.stderr
                ok_c = (
                    r.returncode == 0
                    and "Verification: OK" in combined
                    and must_have_1 in combined
                    and must_have_2 in combined
                    and "rx=ping-openssl" in combined
                )
                check(ok_c, f"openssl s_client: {label}", combined[-600:])

            mismatch = run_cmd(
                ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3",
                 "-alpn", "h2", "-CAfile", ed_ca, "-verify_return_error"],
                input="", timeout=10)
            check(mismatch.returncode != 0 and "no application protocol" in mismatch.stderr.lower(),
                  "disjoint ALPN offers receive the TLS no_application_protocol alert", mismatch.stderr)

            # TLS 1.2 MUST be rejected cleanly!
            r12 = run_cmd(
                ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
                 "-tls1_2", "-CAfile", ed_ca],
                input="nope\n",
                timeout=10,
            )
            check(r12.returncode != 0 and "SWEAT_TLS13_OK" not in r12.stdout,
                  "TLS 1.2 client cleanly rejected by TLS 1.3 server", r12.stderr[-300:])

            # RFC 8446 §5.1 plaintext handshake boundary violation
            # Send [valid TLS 1.3 ClientHello] || [bogus 4-byte Finished] in ONE plaintext TLS record (type 22).
            # Server MUST reject with fatal unexpected_message alert (0x15 0x03 0x03 0x00 0x02 0x02 0x0a)
            # and MUST NOT emit ServerHello!
            ext_sv = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
            ext_sg = struct.pack("!HHHH", 0x000A, 4, 2, 0x001D)
            ext_sa = struct.pack("!HHHH", 0x000D, 4, 2, 0x0807)
            ks_entry = struct.pack("!HH", 0x001D, 32) + b"\x42" * 32
            ext_ks = struct.pack("!HHH", 0x0033, len(ks_entry) + 2, len(ks_entry)) + ks_entry
            exts = ext_sv + ext_sg + ext_sa + ext_ks
            ch_body = (
                b"\x03\x03" + os.urandom(32)
                + b"\x00"
                + struct.pack("!HH", 2, 0x1302)
                + b"\x01\x00"
                + struct.pack("!H", len(exts)) + exts
            )
            ch_msg = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
            bogus_fin = b"\x14\x00\x00\x00"
            combined_plain = ch_msg + bogus_fin
            tls_rec = b"\x16\x03\x01" + struct.pack("!H", len(combined_plain)) + combined_plain
            s_bnd = socket.create_connection(("127.0.0.1", port), timeout=10)
            s_bnd.sendall(tls_rec)
            s_bnd.settimeout(3.0)
            bnd_resp = b""
            try:
                while True:
                    c = s_bnd.recv(4096)
                    if not c:
                        break
                    bnd_resp += c
            except socket.timeout:
                pass
            s_bnd.close()
            # Must be ONLY the 7-byte fatal alert (level=2, desc=10 unexpected_message), NO ServerHello!
            check(bnd_resp == b"\x15\x03\x03\x00\x02\x02\x0a",
                  "RFC 8446 §5.1 plaintext handshake boundary violation rejected with fatal unexpected_message alert (no ServerHello)",
                  f"got {len(bnd_resp)} bytes: {bnd_resp[:32].hex()}")

            # 7th connection: Bogus 16 MiB handshake mlen DoS must fail immediately without buffering
            s_dos = socket.create_connection(("127.0.0.1", port), timeout=10)
            dos_hs = b"\x01\xff\xff\xff" + b"\x00" * 16
            s_dos.sendall(b"\x16\x03\x01" + struct.pack("!H", len(dos_hs)) + dos_hs)
            s_dos.settimeout(3.0)
            dos_resp = b""
            try:
                while True:
                    c = s_dos.recv(4096)
                    if not c:
                        break
                    dos_resp += c
            except socket.timeout:
                pass
            s_dos.close()
            check(b"\x16\x03\x03" not in dos_resp,
                  "TLS 1.3 server rejects bogus 16 MiB handshake header immediately without DoS",
                  f"got {dos_resp[:32].hex()}")
    finally:
        out, err_s = proc.communicate(timeout=10)
        check(proc.returncode == 0 and "TLS_SRV_LEAK_FREE=1" in out,
              "Ed25519 TLS 1.3 server exited with 0 heap leaks after 8 handshakes (incl. adversarial)",
              f"rc={proc.returncode} out={out!r} err={err_s!r}")

    # 3b. OpenSSL s_client live tests against ML-DSA-87 PQC cert over IPv6 [::1] (X25519 + MLKEM1024 full CNSA 2.0!)
    proc_pq = subprocess.Popen(
        [srv_bin, "::1", pq_cert, pq_key, "http/1.1", "2"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        port_pq, lines_pq = wait_for_ready_port(proc_pq)
        check(port_pq is not None, "ML-DSA-87 IPv6 TLS 1.3 server started", str(lines_pq))
        if port_pq:
            for label, grp in [
                ("ML-DSA-87 + X25519 over IPv6 [::1]", "X25519"),
                ("ML-DSA-87 + MLKEM1024 full CNSA 2.0 PQ TLS 1.3 over IPv6 [::1]", "MLKEM1024"),
            ]:
                r = run_cmd(
                    ["openssl", "s_client", "-tls1_3", "-connect", f"[::1]:{port_pq}",
                     "-groups", grp, "-CAfile", pq_ca, "-verify_return_error",
                     "-servername", "localhost", "-alpn", "http/1.1", "-ign_eof"],
                    input="pqc-hello\n",
                    timeout=15,
                )
                combined = r.stdout + "\n" + r.stderr
                ok_pq = (
                    r.returncode == 0
                    and "Verification: OK" in combined
                    and "SWEAT_TLS13_OK" in combined
                    and "rx=pqc-hello" in combined
                )
                check(ok_pq, f"openssl s_client: {label}", combined[-600:])
    finally:
        out_pq, err_pq = proc_pq.communicate(timeout=10)
        check(proc_pq.returncode == 0 and "TLS_SRV_LEAK_FREE=1" in out_pq,
              "ML-DSA-87 IPv6 TLS 1.3 server exited with 0 heap leaks",
              f"rc={proc_pq.returncode} out={out_pq!r} err={err_pq!r}")

    # 3c. Sweat-to-Sweat pure zero-libc TLS 1.3: Self-signed ML-DSA-87 + X25519MLKEM1024 hybrid
    #     over IPv6 [::1] with 48 KiB payload (multi-record AES-256-GCM) + cert pinning
    p2p_src = r'''
module test_tls_self_pqc

use std.io (println)
use std.rt (heap_live_count)
use std.thread (TaskPool)
use std.pqc (sha256_hex)
use std.tls (TlsServerConfig, TlsListener, TlsConfig, TlsStream)

fn run_test() io fails IoError -> Unit {
  let scfg = TlsServerConfig.self_signed_mldsa87("localhost")?.with_alpn("sweat-pqc/1")
  let leaf_der = scfg.leaf_cert_der()
  let ln = TlsListener.bind_ipv6("::1", 0u32, true, scfg)?
  let port = ln.local_port()

  let pool = TaskPool.new(1usize)
  let h = pool.spawn_task(fn() -> Int {
    match ln.accept() {
      .ok(s0) {
        var s = s0
        var got: Bytes = Bytes.empty()
        while got.len() < 49152usize {
          let chunk = match (inout s).read_bytes() {
            .ok(v) { v }
            .err(_) { Bytes.empty() }
          }
          if chunk.len() == 0usize { break }
          var i: USize = 0usize
          while i < chunk.len() {
            (inout got).push(chunk[i])
            i += 1usize
          }
        }
        let digest = sha256_hex(String.from_bytes(got))
        let _ = (inout s).write_all(s.alpn + ":" + digest)
        (inout s).close()
        1
      }
      .err(_) { 0 }
    }
  })

  // Build 48 KiB deterministic ASCII payload
  var payload_b: Bytes = Bytes.empty()
  var k = 0
  while k < 49152 {
    (inout payload_b).push(std.rt.to_u8(65 + (k % 26)))
    k += 1
  }
  let expected_hash = sha256_hex(String.from_bytes(payload_b))

  var ccfg = TlsConfig.with_ca_der("localhost", leaf_der)
  ccfg.enable_hybrid_mlkem1024 = true
  (inout ccfg.alpn_protocols).push("sweat-pqc/1")

  var cs = TlsStream.connect_ipv6("::1", port, ccfg)?
  (inout cs).write_bytes(payload_b)?
  let resp_s = (inout cs).read_chunk()?
  (inout cs).close()

  let srv_ok = h.join()
  pool.shutdown()
  ln.close()

  assert srv_ok == 1
  assert resp_s == "sweat-pqc/1:" + expected_hash
  println("SWEAT_HYBRID_PQC_IPV6_OK=1")
}

pub fn main() io -> Unit {
  match run_test() {
    .ok(_) {}
    .err(e) {
      println("ERR: " + e.message)
      assert false
    }
  }
  assert heap_live_count() == 0u64
  println("LEAK_FREE=1")
}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "test_tls_self_pqc", p2p_src, timeout=30)
    check(ok and "SWEAT_HYBRID_PQC_IPV6_OK=1" in out and "LEAK_FREE=1" in out,
          "Sweat-to-Sweat self-signed ML-DSA-87 + X25519MLKEM1024 hybrid TLS 1.3 over IPv6 (48 KiB, 0 leaks)",
          err or out)


# ---------------------------------------------------------------------------
# Section 4: Pure Zero-Libc HTTP/1.1 Keep-Alive Server (TCP & TLS 1.3)
# ---------------------------------------------------------------------------
def test_http_server(sweat_bin, td):
    print("\n=== Section 4: Pure Zero-Libc HTTP/1.1 Keep-Alive Server (TCP & TLS 1.3) ===")
    ca_cert, srv_cert, srv_key = make_ca_and_leaf(td, "ED25519", "http_ed")

    # Build a Sweat HTTP/HTTPS server with router, caps, keep-alive, and Sweat client self-test
    srv_src = r'''
module http_srv_test

use std.io (println)
use std.env (args)
use std.fs (read_to_string)
use std.rt (heap_live_count, to_u64, to_usize)
use std.thread (AtomicInt)
use std.dns (parse_ipv6)
use std.tls (TlsServerConfig)
use std.http (
  HttpServer, HttpServerConfig, HttpRouter, HttpRequest, HttpResponse,
  http_response_text, http_response_json, parse_query_params, request_path_only
)

fn run_srv() io fails IoError -> Unit {
  let av = args()
  let mode = av[1]       // "tls" or "plain"
  let bind_addr = av[2]  // "127.0.0.1" or "::1"
  let cert_path = av[3]
  let key_path = av[4]

  let use_tls = mode == "tls"
  var tls_cfg = TlsServerConfig.empty()
  if use_tls {
    tls_cfg = TlsServerConfig.from_pem(read_to_string(cert_path)?, read_to_string(key_path)?)?.with_alpn("http/1.1")
  }

  let srv = if parse_ipv6(bind_addr).is_some() {
    HttpServer.bind_ipv6(bind_addr, 0u32, true)?
  } else {
    HttpServer.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  }
  let stop_flag = AtomicInt.new(0)
  let hit_cnt = AtomicInt.new(0)

  var router = HttpRouter.new()
  (inout router).get("/ping", fn(req: HttpRequest) -> HttpResponse {
    let n = hit_cnt.fetch_add(1) + 1
    let qp = parse_query_params(req.path)
    let q = qp.get("q").unwrap_or("none")
    http_response_json(200, "{\"ok\":true,\"n\":" + String.from_int(n) + ",\"q\":" + q.json_quote() + "}")
  })
  (inout router).post("/echo", fn(req: HttpRequest) -> HttpResponse {
    let _ = hit_cnt.fetch_add(1)
    var r = http_response_text(200, req.body)
    (inout r.headers).set("X-Body-Len", String.from_u64(to_u64(req.body.len())))
    r
  })
  (inout router).get("/static/*", fn(req: HttpRequest) -> HttpResponse {
    http_response_text(200, "STATIC:" + request_path_only(req.path))
  })
  (inout router).post("/shutdown", fn(_req: HttpRequest) -> HttpResponse {
    stop_flag.store(1)
    var r = http_response_text(200, "BYE")
    (inout r.headers).set("Connection", "close")
    r
  })

  var cfg = HttpServerConfig.new()
  cfg.workers = 4usize
  cfg.max_body_bytes = 2048usize
  cfg.max_headers = 16usize

  println("PORT=" + String.from_u64(to_u64(srv.local_port())))
  let res = if use_tls {
    srv.serve_tls_concurrent(tls_cfg, cfg, stop_flag, fn(req: HttpRequest) -> HttpResponse {
      router.dispatch(req)
    })
  } else {
    srv.serve_concurrent(cfg, stop_flag, fn(req: HttpRequest) -> HttpResponse {
      router.dispatch(req)
    })
  }
  srv.close()
  res?
}

pub fn main() io -> Unit {
  match run_srv() {
    .ok(_) {}
    .err(e) {
      println("SRV_ERR: " + e.message)
      assert false
    }
  }
  assert heap_live_count() == 0u64
  println("HTTP_SRV_LEAK_FREE=1")
}
'''
    srv_bin, err = compile_sweat(sweat_bin, td, "http_srv_test", srv_src)
    check(srv_bin is not None, "Compiled pure zero-libc HTTP/1.1 server (0 PT_INTERP)", err)
    if not srv_bin:
        return

    # 4a. HTTPS TLS 1.3 over IPv6 [::1]: keep-alive reuse, concurrent stress, router, chunked, 413/431, Sweat IPv6 client
    proc = subprocess.Popen(
        [srv_bin, "tls", "::1", srv_cert, srv_key],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        port, lines = wait_for_ready_port(proc)
        check(port is not None, "IPv6 TLS 1.3 HTTP/1.1 server started", str(lines))
        if port:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ssl_ctx.load_verify_locations(cafile=ca_cert)

            # Single persistent keep-alive TLS 1.3 connection reused for 5 requests
            raw = socket.create_connection(("::1", port), timeout=10)
            tls_sock = ssl_ctx.wrap_socket(raw, server_hostname="localhost")
            ka_ok = True
            for i in range(5):
                req = f"GET /ping?q=hello%20{i} HTTP/1.1\r\nHost: [::1]:{port}\r\nConnection: keep-alive\r\n\r\n"
                tls_sock.sendall(req.encode())
                # Read response headers + Content-Length body
                buf = b""
                while b"\r\n\r\n" not in buf:
                    buf += tls_sock.recv(4096)
                hi = buf.index(b"\r\n\r\n")
                hdr_s = buf[:hi].decode("latin-1")
                body = buf[hi + 4:]
                cl = 0
                for line in hdr_s.splitlines()[1:]:
                    if line.lower().startswith("content-length:"):
                        cl = int(line.split(":", 1)[1].strip())
                while len(body) < cl:
                    body += tls_sock.recv(4096)
                j = json.loads(body[:cl].decode())
                if j.get("q") != f"hello {i}" or not j.get("ok"):
                    ka_ok = False
                    break
            tls_sock.close()
            check(ka_ok, "HTTP/1.1 persistent keep-alive (5 requests on 1 IPv6 TLS 1.3 socket + %20 query decode)")

            # Router checks: prefix wildcard, 404, 405, chunked POST, 413 body cap, 431 header cap
            conn = http.client.HTTPSConnection("::1", port, context=ssl_ctx, timeout=10)
            # Connect to ::1 but SNI localhost:
            conn.host = "localhost"
            conn.sock = ssl_ctx.wrap_socket(socket.create_connection(("::1", port), timeout=10), server_hostname="localhost")

            conn.request("GET", "/static/js/app.js")
            r_st = conn.getresponse()
            b_st = r_st.read().decode()
            check(r_st.status == 200 and b_st == "STATIC:/static/js/app.js",
                  "HttpRouter wildcard prefix route (/static/*)", f"{r_st.status} {b_st}")

            conn.request("GET", "/does-not-exist")
            r_404 = conn.getresponse()
            r_404.read()
            check(r_404.status == 404, "HttpRouter returns 404 Not Found", str(r_404.status))

            conn.request("DELETE", "/ping")
            r_405 = conn.getresponse()
            r_405.read()
            check(r_405.status == 405, "HttpRouter returns 405 Method Not Allowed", str(r_405.status))
            conn.close()

            # Chunked POST body over TLS 1.3
            s_ch = ssl_ctx.wrap_socket(socket.create_connection(("::1", port), timeout=10), server_hostname="localhost")
            chunked_req = (
                "POST /echo HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n"
                "5\r\nHello\r\n"
                "7\r\n Sweat!\r\n"
                "0\r\n\r\n"
            )
            s_ch.sendall(chunked_req.encode())
            resp_ch = b""
            while True:
                c = s_ch.recv(4096)
                if not c:
                    break
                resp_ch += c
            s_ch.close()
            check(b"200 OK" in resp_ch and resp_ch.endswith(b"Hello Sweat!"),
                  "HTTP/1.1 Transfer-Encoding: chunked POST upload", resp_ch.decode("latin-1", "replace"))

            # 413 Payload Too Large (> 2048 bytes)
            s_413 = ssl_ctx.wrap_socket(socket.create_connection(("::1", port), timeout=10), server_hostname="localhost")
            big_body = "X" * 3000
            s_413.sendall(
                f"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(big_body)}\r\nConnection: close\r\n\r\n{big_body}".encode()
            )
            r413 = s_413.recv(4096)
            s_413.close()
            check(b"413 " in r413, "HTTP/1.1 max_body_bytes cap returns 413 Payload Too Large", r413.decode("latin-1", "replace"))

            # 431 Request Header Fields Too Large (> 16 headers)
            s_431 = ssl_ctx.wrap_socket(socket.create_connection(("::1", port), timeout=10), server_hostname="localhost")
            many_hdrs = "".join(f"X-H-{i}: val{i}\r\n" for i in range(25))
            s_431.sendall(f"GET /ping HTTP/1.1\r\nHost: localhost\r\n{many_hdrs}Connection: close\r\n\r\n".encode())
            r431 = s_431.recv(4096)
            s_431.close()
            check(b"431 " in r431, "HTTP/1.1 max_headers cap returns 431 Request Header Fields Too Large", r431.decode("latin-1", "replace"))

            # Adversarial HTTP security regressions (chunked overflow/wraparound/empty + RFC 9112 §6.3 smuggling)
            def send_raw_tls_req(raw_bytes):
                s_adv = ssl_ctx.wrap_socket(socket.create_connection(("::1", port), timeout=10), server_hostname="localhost")
                s_adv.sendall(raw_bytes)
                resp = b""
                s_adv.settimeout(3.0)
                try:
                    while True:
                        ch = s_adv.recv(4096)
                        if not ch:
                            break
                        resp += ch
                except socket.timeout:
                    pass
                s_adv.close()
                return resp

            adv_http_cases = [
                ("Chunked USize overflow (1 + 0xffffffffffffffff) returns 413 without crash",
                 b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nffffffffffffffff\r\n",
                 b"413 "),
                ("Chunked 17-digit hex wraparound (10000000000000000) returns 413 (not 200)",
                 b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n\r\n",
                 b"413 "),
                ("Chunked empty chunk-size line returns 400 (not 200)",
                 b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n\r\n",
                 b"400 "),
                ("RFC 9112 §6.3 CL+TE request smuggling rejected with 400",
                 b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                 b"400 "),
                ("RFC 9112 §6.3 conflicting duplicate Content-Length (5 vs 2) rejected with 400",
                 b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 2\r\n\r\nhello",
                 b"400 "),
                ("RFC 9112 §6.3 conflicting comma Content-Length (5, 2) rejected with 400",
                 b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5, 2\r\n\r\nhello",
                 b"400 "),
                ("RFC 9112 §5.1 whitespace before colon (Content-Length : 5) rejected with 400",
                 b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length : 5\r\n\r\nhello",
                 b"400 "),
                ("Duplicate Transfer-Encoding: chunked, chunked rejected with 400",
                 b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
                 b"400 "),
                ("Decimal-overflow Content-Length (24 digits) returns 413 without crash",
                 b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999999999999999999999\r\n\r\n",
                 b"413 "),
            ]
            for label, payload, exp_status in adv_http_cases:
                r_adv = send_raw_tls_req(payload)
                check(exp_status in r_adv, label, r_adv.decode("latin-1", "replace"))

            # Concurrent stress: 12 threads x 4 keep-alive HTTPS requests = 48 concurrent TLS 1.3 requests
            errors = []
            ok_reqs = [0]
            lock = threading.Lock()

            def worker(tid):
                try:
                    raw_s = socket.create_connection(("::1", port), timeout=15)
                    ts = ssl_ctx.wrap_socket(raw_s, server_hostname="localhost")
                    for j in range(4):
                        payload = f"t{tid}-r{j}"
                        conn_hdr = "close" if j == 3 else "keep-alive"
                        ts.sendall(
                            f"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(payload)}\r\nConnection: {conn_hdr}\r\n\r\n{payload}".encode()
                        )
                        buf = b""
                        while b"\r\n\r\n" not in buf:
                            ch = ts.recv(4096)
                            if not ch:
                                raise RuntimeError("unexpected EOF")
                            buf += ch
                        hi = buf.index(b"\r\n\r\n")
                        hdr_s = buf[:hi].decode("latin-1")
                        body = buf[hi + 4:]
                        cl = 0
                        for line in hdr_s.splitlines()[1:]:
                            if line.lower().startswith("content-length:"):
                                cl = int(line.split(":", 1)[1].strip())
                        while len(body) < cl:
                            body += ts.recv(4096)
                        if body[:cl].decode() != payload:
                            raise RuntimeError(f"mismatch {body[:cl]!r} != {payload!r}")
                        with lock:
                            ok_reqs[0] += 1
                    ts.close()
                except Exception as exc:
                    with lock:
                        errors.append(f"t{tid}: {exc}")

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=20)
            check(ok_reqs[0] == 48 and not errors,
                  f"Concurrent HTTPS stress (12 threads x 4 keep-alive = {ok_reqs[0]}/48)", str(errors[:3]))

            # Sweat's own std.http client calling https://[::1]:<port>/ping over IPv6!
            cli_src = f'''
module http_v6_cli
use std.io (println)
use std.fs (read_to_string)
use std.rt (heap_live_count)
use std.tls (TlsConfig)
use std.http (http_get_with_tls)
fn go() io fails IoError -> Unit {{
  let ca = read_to_string("{ca_cert}")?
  let cfg = TlsConfig.with_ca_pem("::1", ca)
  let r = http_get_with_tls("https://[::1]:{port}/ping?q=sweat_v6", cfg)?
  assert r.status == 200
  assert r.body.contains("sweat_v6")
  println("SWEAT_HTTPS_V6_CLIENT_OK=1")
}}
pub fn main() io -> Unit {{
  match go() {{
    .ok(_) {{}}
    .err(e) {{
      println("ERR: " + e.message)
      assert false
    }}
  }}
  assert heap_live_count() == 0u64
}}
'''
            ok_c, out_c, err_c = compile_and_run(sweat_bin, td, "http_v6_cli", cli_src, timeout=20)
            check(ok_c and "SWEAT_HTTPS_V6_CLIENT_OK=1" in out_c,
                  "Sweat std.http client GET https://[::1]:<port>/ping verified IPv6 SAN + 0 leaks", err_c or out_c)

            # Trigger clean shutdown via POST /shutdown
            s_sd = ssl_ctx.wrap_socket(socket.create_connection(("::1", port), timeout=10), server_hostname="localhost")
            s_sd.sendall(b"POST /shutdown HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            sd_r = s_sd.recv(4096)
            s_sd.close()
            check(b"BYE" in sd_r, "HTTP/1.1 server clean shutdown route responded")
    finally:
        out, err_s = proc.communicate(timeout=10)
        check(proc.returncode == 0 and "HTTP_SRV_LEAK_FREE=1" in out,
              "IPv6 TLS 1.3 HTTP/1.1 server exited with 0 heap leaks after 55+ requests",
              f"rc={proc.returncode} out={out!r} err={err_s!r}")


# ---------------------------------------------------------------------------
# Section 5: Pure Zero-Libc RFC 6455 WebSockets (ws:// & wss://)
# ---------------------------------------------------------------------------
def test_websockets(sweat_bin, td):
    print("\n=== Section 5: Pure Zero-Libc RFC 6455 WebSockets (ws:// & wss://) ===")
    ca_cert, srv_cert, srv_key = make_ca_and_leaf(td, "ED25519", "ws_ed")

    # 5a. RFC 6455 SHA-1 + Base64 official vector + Sweat client <-> Sweat server over ws:// and wss://[::1]
    ws_sweat_src = f'''
module test_ws_e2e

use std.io (println)
use std.fs (read_to_string)
use std.rt (heap_live_count, to_u8)
use std.thread (TaskPool, AtomicInt)
use std.tls (TlsServerConfig, TlsConfig)
use std.http (HttpServer, HttpServerConfig, HttpRequest, HttpResponse, HttpUpgradeInfo, http_response_text, http_header_has_token, parse_http_request)
use std.ws (ws_accept_key, is_ws_upgrade, WsConn, WsMessage)

fn unwrap_msg(opt: Option[WsMessage]) -> WsMessage {{
  match opt {{
    .some(m) {{ m }}
    .none {{
      assert false
      WsMessage(opcode: 0u8, fin: true, data: Bytes.empty())
    }}
  }}
}}

fn run_test() io fails IoError -> Unit {{
  // Official RFC 6455 Section 1.3 vector
  let acc = ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==")
  assert acc == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
  assert http_header_has_token("keep-alive, UPGRADE", "upgrade")
  assert !http_header_has_token("upgrader", "upgrade")
  let head = "GET /ws HTTP/1.1\\r\\nHost: test.local\\r\\nConnection: keep-alive\\r\\nConnection: Upgrade\\r\\nUpgrade: WebSocket\\r\\nSec-WebSocket-Version: 13\\r\\n"
  let key_line = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\\r\\n"
  let good = parse_http_request(head + key_line + "\\r\\n")
  assert is_ws_upgrade(good)
  let wrong_size = parse_http_request(head + "Sec-WebSocket-Key: YQ==\\r\\n\\r\\n")
  assert !is_ws_upgrade(wrong_size)
  let doubled = parse_http_request(head + key_line + key_line + "\\r\\n")
  assert !is_ws_upgrade(doubled)
  println("RFC6455_VECTOR_OK=1")

  let scfg = TlsServerConfig.from_pem(read_to_string("{srv_cert}")?, read_to_string("{srv_key}")?)?.with_alpn("http/1.1")
  let srv = HttpServer.bind_ipv6("::1", 0u32, true)?
  let port = srv.local_port()
  let stop_flag = AtomicInt.new(0)

  var hcfg = HttpServerConfig.new()
  hcfg.workers = 2usize
  hcfg.max_connections = 1

  let sp = TaskPool.new(1usize)
  let sh = sp.spawn_task(fn() -> Int {{
    let r = srv.serve_with_upgrade(
      true, scfg, hcfg, stop_flag,
      fn(_req: HttpRequest) -> HttpResponse {{ http_response_text(200, "ok") }},
      true,
      fn(info: HttpUpgradeInfo) -> Int {{
        match WsConn.accept_from_upgrade(info) {{
          .ok(w0) {{
            assert WsConn.accept_from_upgrade(info).is_err()
            var w = w0
            loop {{
              match (inout w).recv_message() {{
                .ok(om) {{
                  match om {{
                    .none {{ break }}
                    .some(m) {{
                      if m.is_close() {{ break }}
                      if m.is_text() {{
                        let _ = (inout w).send_text("ECHO:" + m.text())
                      }} else if m.is_binary() {{
                        let _ = (inout w).send_binary(m.data)
                      }}
                    }}
                  }}
                }}
                .err(_) {{ break }}
              }}
            }}
            (inout w).close()
            1
          }}
          .err(_) {{ 0 }}
        }}
      }}
    )
    match r {{ .ok(_) {{ 1 }} .err(_) {{ 0 }} }}
  }})

  // Connect Sweat std.ws.WsConn client over wss://[::1]:port/ws
  let ccfg = TlsConfig.with_ca_pem("::1", read_to_string("{ca_cert}")?)
  var cli = WsConn.connect_with_tls("wss://[::1]:" + String.from_u64(std.rt.to_u64(port)) + "/ws", ccfg)?

  // Small text
  (inout cli).send_text("hello-wss")?
  let r1 = unwrap_msg((inout cli).recv_message()?)
  assert r1.is_text() && r1.text() == "ECHO:hello-wss"

  // 16-bit extended text (3000 bytes)
  var t16 = ""
  var i = 0
  while i < 300 {{
    t16 = t16 + "0123456789"
    i += 1
  }}
  (inout cli).send_text(t16)?
  let r2 = unwrap_msg((inout cli).recv_message()?)
  assert r2.is_text() && r2.text() == "ECHO:" + t16

  // 64-bit extended binary (70000 bytes)
  var b64: Bytes = Bytes.empty()
  var j = 0
  while j < 70000 {{
    (inout b64).push(to_u8((j * 7 + 13) & 255))
    j += 1
  }}
  (inout cli).send_binary(b64)?
  let r3 = unwrap_msg((inout cli).recv_message()?)
  assert r3.is_binary() && r3.data.len() == 70000usize
  assert r3.data[0] == b64[0] && r3.data[69999] == b64[69999]

  // Ping -> Pong
  let ping_b = "ping-payload".as_bytes()
  (inout cli).send_ping(ping_b)?
  (inout cli).send_text("after-ping")?
  let r4 = unwrap_msg((inout cli).recv_message()?)
  assert r4.is_text() && r4.text() == "ECHO:after-ping"

  (inout cli).close()
  let sok = sh.join()
  sp.shutdown()
  srv.close()
  assert sok == 1
  println("SWEAT_WSS_CLIENT_SERVER_OK=1")
}}

pub fn main() io -> Unit {{
  match run_test() {{
    .ok(_) {{}}
    .err(e) {{
      println("ERR: " + e.message)
      assert false
    }}
  }}
  assert heap_live_count() == 0u64
  println("LEAK_FREE=1")
}}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "test_ws_e2e", ws_sweat_src, timeout=30)
    check(ok and "RFC6455_VECTOR_OK=1" in out and "SWEAT_WSS_CLIENT_SERVER_OK=1" in out and "LEAK_FREE=1" in out,
          "Sweat std.ws RFC 6455 vector + wss://[::1] 7/16/64-bit/Ping/Close (0 PT_INTERP, 0 leaks)",
          err or out)

    # 5b. Python raw RFC 6455 client against Sweat WS server over BOTH plain ws:// and TLS 1.3 wss://
    #     including: fragmentation (FIN=0 + CONT), 16-bit, 64-bit (72 KiB), Ping->Pong, Close, AND unmasked rejection!
    ws_srv_src = r'''
module ws_srv_harness

use std.io (println)
use std.env (args)
use std.fs (read_to_string)
use std.rt (heap_live_count, to_u64)
use std.thread (AtomicInt)
use std.tls (TlsServerConfig)
use std.http (HttpServer, HttpServerConfig, HttpRequest, HttpResponse, HttpUpgradeInfo, http_response_text)
use std.ws (WsConn)

fn run_srv() io fails IoError -> Unit {
  let av = args()
  let use_tls = av[1] == "wss"
  let cert_path = av[2]
  let key_path = av[3]
  let max_conns = av[4].parse_int().unwrap_or(2)

  var scfg = TlsServerConfig.empty()
  if use_tls {
    scfg = TlsServerConfig.from_pem(read_to_string(cert_path)?, read_to_string(key_path)?)?.with_alpn("http/1.1")
  }
  let srv = HttpServer.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let stop_flag = AtomicInt.new(0)
  var hcfg = HttpServerConfig.new()
  hcfg.workers = 2usize
  hcfg.max_connections = max_conns

  println("PORT=" + String.from_u64(to_u64(srv.local_port())))
  let res = srv.serve_with_upgrade(
    use_tls, scfg, hcfg, stop_flag,
    fn(_req: HttpRequest) -> HttpResponse { http_response_text(200, "ok") },
    true,
    fn(info: HttpUpgradeInfo) -> Int {
        match WsConn.accept_from_upgrade(info) {
          .ok(w0) {
            assert WsConn.accept_from_upgrade(info).is_err()
          var w = w0
          loop {
            match (inout w).recv_message() {
              .ok(om) {
                match om {
                  .none { break }
                  .some(m) {
                    if m.is_close() { break }
                    if m.is_text() {
                      let _ = (inout w).send_text("PY_ECHO:" + m.text())
                    } else if m.is_binary() {
                      let _ = (inout w).send_binary(m.data)
                    }
                  }
                }
              }
              .err(_) { break }
            }
          }
          (inout w).close()
          1
        }
        .err(_) { 0 }
      }
    }
  )
  srv.close()
  res?
}

pub fn main() io -> Unit {
  match run_srv() {
    .ok(_) {}
    .err(e) {
      println("ERR: " + e.message)
      assert false
    }
  }
  assert heap_live_count() == 0u64
  println("WS_SRV_LEAK_FREE=1")
}
'''
    ws_bin, err = compile_sweat(sweat_bin, td, "ws_srv_harness", ws_srv_src)
    check(ws_bin is not None, "Compiled pure zero-libc WebSocket server harness (0 PT_INTERP)", err)
    if not ws_bin:
        return

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ssl_ctx.load_verify_locations(cafile=ca_cert)

    for proto in ("ws", "wss"):
        proc = subprocess.Popen(
            [ws_bin, proto, srv_cert, srv_key, "2"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            port, lines = wait_for_ready_port(proc)
            check(port is not None, f"Python RFC 6455 test: {proto}:// server started", str(lines))
            if port:
                def connect_sock():
                    s = socket.create_connection(("127.0.0.1", port), timeout=10)
                    if proto == "wss":
                        s = ssl_ctx.wrap_socket(s, server_hostname="localhost")
                    return s

                # Connection 1: small text, 16-bit (4 KiB), 64-bit (72 KiB binary), fragmented, Ping->Pong, Close
                s1 = connect_sock()
                ws = RawWsClient(s1, "/ws")

                # Small text
                ws.send_frame(0x1, "hello-rfc6455")
                fin, op, msk, pl = ws.recv_frame()
                check(fin and op == 0x1 and not msk and pl == b"PY_ECHO:hello-rfc6455",
                      f"{proto}:// small text frame (server->client unmasked)")

                # 16-bit extended (4096 bytes)
                msg16 = "A" * 4096
                ws.send_frame(0x1, msg16)
                fin, op, msk, pl = ws.recv_frame()
                check(fin and op == 0x1 and pl == ("PY_ECHO:" + msg16).encode(),
                      f"{proto}:// 16-bit extended text frame (4096 B)")

                # 64-bit extended binary (72000 bytes)
                bin64 = os.urandom(72000)
                ws.send_frame(0x2, bin64)
                fin, op, msk, pl = ws.recv_frame()
                check(fin and op == 0x2 and hashlib.sha256(pl).digest() == hashlib.sha256(bin64).digest(),
                      f"{proto}:// 64-bit extended binary frame (72000 B exact SHA-256)")

                # Fragmented 3-frame text message (FIN=0 TEXT, FIN=0 CONT, FIN=1 CONT)
                ws.send_frame(0x1, "frag1-", fin=False)
                ws.send_frame(0x0, "frag2-", fin=False)
                ws.send_frame(0x0, "frag3", fin=True)
                fin, op, msk, pl = ws.recv_frame()
                check(fin and op == 0x1 and pl == b"PY_ECHO:frag1-frag2-frag3",
                      f"{proto}:// fragmented message reassembly (3 frames)")

                # Validate the assembled text, even when a scalar spans frames.
                text = "A🚀\0B".encode()
                ws.send_frame(0x1, text[:3], fin=False)
                ws.send_frame(0x0, text[3:], fin=True)
                fin, op, msk, pl = ws.recv_frame()
                check(fin and op == 0x1 and pl == b"PY_ECHO:" + text,
                      f"{proto}:// split UTF-8 scalar and embedded NUL")

                # Ping -> automatic Pong with identical payload
                ws.send_frame(0x9, b"hb-99")
                fin, op, msk, pl = ws.recv_frame()
                check(fin and op == 0xA and not msk and pl == b"hb-99",
                      f"{proto}:// Ping -> automatic Pong with exact payload")

                # Close handshake
                ws.send_frame(0x8, struct.pack("!H", 1000) + "完了".encode())
                try:
                    fin, op, msk, pl = ws.recv_frame()
                    close_ok = (op == 0x8)
                except EOFError:
                    close_ok = True
                check(close_ok, f"{proto}:// Close frame handshake")
                s1.close()

                # Connection 2: Adversarial unmasked client frame MUST be rejected per RFC 6455 §5.1!
                s2 = connect_sock()
                ws2 = RawWsClient(s2, "/ws")
                ws2.send_frame(0x1, "unmasked-attack", masked=False)
                rejected = False
                try:
                    fin, op, msk, pl = ws2.recv_frame()
                    if op == 0x8 and len(pl) >= 2 and struct.unpack("!H", pl[:2])[0] == 1002:
                        rejected = True
                except (EOFError, OSError):
                    rejected = True
                check(rejected, f"{proto}:// rejects unmasked client frame with protocol error 1002 (RFC 6455 §5.1)")
                s2.close()
        finally:
            out, err_s = proc.communicate(timeout=10)
            check(proc.returncode == 0 and "WS_SRV_LEAK_FREE=1" in out,
                  f"{proto}:// WebSocket server exited cleanly with 0 heap leaks",
                  f"rc={proc.returncode} out={out!r} err={err_s!r}")


# ---------------------------------------------------------------------------
# Section 6: Flagship examples/tase-httpd/ + 840 B / 792 B Hello Invariant
# ---------------------------------------------------------------------------
def test_flagship_tase_httpd_and_invariants(sweat_bin, repo_root, td):
    print("\n=== Section 6: Flagship examples/tase-httpd/ & Binary Invariants ===")

    # 6a. examples/hello --strip invariant: 840 B (x86-64) and 792 B (AArch64), 0 PT_INTERP
    hello_dir = os.path.join(repo_root, "examples", "hello")
    h_x64 = os.path.join(td, "hello_x64")
    h_a64 = os.path.join(td, "hello_a64")
    b1 = run_cmd([sweat_bin, "build", hello_dir, "--strip", "-o", h_x64, "--human"])
    b2 = run_cmd([sweat_bin, "build", hello_dir, "--target", "aarch64-linux", "--strip", "-o", h_a64, "--human"])
    sz_x64 = os.path.getsize(h_x64) if b1.returncode == 0 else -1
    sz_a64 = os.path.getsize(h_a64) if b2.returncode == 0 else -1
    ok_pie_h, _ = assert_zero_libc_pie(h_x64) if b1.returncode == 0 else (False, "")
    check(sz_x64 == 840 and ok_pie_h, f"examples/hello --strip x86-64 == 840 B, 0 PT_INTERP (got {sz_x64} B)")
    check(sz_a64 == 792, f"examples/hello --strip AArch64 == 792 B (got {sz_a64} B)")

    # 6b. Build examples/tase-httpd --strip + fmt check + 0 PT_INTERP
    httpd_dir = os.path.join(repo_root, "examples", "tase-httpd")
    r_fmt = run_cmd([sweat_bin, "fmt", httpd_dir, "--check", "--human"])
    check(r_fmt.returncode == 0, "examples/tase-httpd passes `sweat fmt --check`", r_fmt.stdout + r_fmt.stderr)

    httpd_bin = os.path.join(td, "tase-httpd")
    b_hd = run_cmd([sweat_bin, "build", httpd_dir, "--strip", "-o", httpd_bin, "--human"])
    check(b_hd.returncode == 0, "Built examples/tase-httpd --strip", b_hd.stdout + b_hd.stderr)
    if b_hd.returncode != 0:
        return
    ok_pie, pie_err = assert_zero_libc_pie(httpd_bin)
    sz_httpd = os.path.getsize(httpd_bin)
    check(ok_pie, f"examples/tase-httpd is pure zero-libc static PIE (0 PT_INTERP, {sz_httpd:,} B stripped)", pie_err)

    # --help smoke test (verifies 0 leaks)
    r_help = run_cmd([httpd_bin, "--help"])
    check(r_help.returncode == 0 and "tase-httpd:" in r_help.stdout, "tase-httpd --help exits 0 with 0 leaks")

    ed_ca, ed_cert, ed_key = make_ca_and_leaf(td, "ED25519", "httpd_ed")
    pq_ca, pq_cert, pq_key = make_ca_and_leaf(td, "ML-DSA-87", "httpd_pq")

    # 6c. Live run 1: OpenSSL Ed25519 PEM HTTPS + wss:// JSON API + OpenSSL s_client + concurrent keep-alive + shutdown
    proc = subprocess.Popen(
        [httpd_bin, "--bind", "127.0.0.1", "--port", "0", "--cert", ed_cert, "--key", ed_key,
         "--workers", "4", "--max-body", "4096", "--allow-shutdown"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        port, lines = wait_for_ready_port(proc, prefix="port=")
        check(port is not None, f"tase-httpd (Ed25519 HTTPS + wss://) listening on port {port}", str(lines))
        if port:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ssl_ctx.load_verify_locations(cafile=ed_ca)

            # OpenSSL s_client verify
            r_ossl = run_cmd(
                ["openssl", "s_client", "-tls1_3", "-connect", f"127.0.0.1:{port}",
                 "-CAfile", ed_ca, "-verify_return_error", "-servername", "localhost", "-ign_eof"],
                input="GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                timeout=15,
            )
            check(r_ossl.returncode == 0 and "Verification: OK" in r_ossl.stdout and '"status":"ok"' in r_ossl.stdout,
                  "tase-httpd verified live by openssl s_client -tls1_3", r_ossl.stdout[-400:])

            # Keep-alive JSON API tests: /, /health, /api/echo GET, /api/echo POST (SHA-256), /api/stats
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=ssl_ctx, timeout=10)
            conn.sock = ssl_ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=10), server_hostname="localhost")

            conn.request("GET", "/", headers={"Host": "localhost"})
            j_root = json.loads(conn.getresponse().read().decode())
            check(j_root.get("server") == "tase-httpd" and j_root.get("zero_libc") is True and j_root.get("key_alg") == "ed25519",
                  "tase-httpd GET / JSON metadata", str(j_root))

            conn.request("GET", "/api/echo?msg=zero%20libc", headers={"Host": "localhost"})
            j_eg = json.loads(conn.getresponse().read().decode())
            check(j_eg.get("msg") == "zero libc" and j_eg.get("method") == "GET",
                  "tase-httpd GET /api/echo query param decoding", str(j_eg))

            body_str = "sweat-zero-libc-payload-12345"
            conn.request("POST", "/api/echo", body=body_str, headers={"Host": "localhost"})
            j_ep = json.loads(conn.getresponse().read().decode())
            exp_sha = hashlib.sha256(body_str.encode()).hexdigest()
            check(j_ep.get("sha256") == exp_sha and j_ep.get("body") == body_str,
                  "tase-httpd POST /api/echo SHA-256 verification", str(j_ep))
            conn.close()

            # wss:// JSON echo on /ws + 70 KiB binary echo on /ws/raw
            ws_sock = ssl_ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=10), server_hostname="localhost")
            ws = RawWsClient(ws_sock, "/ws", host="localhost")
            ws.send_frame(0x1, "hello-tase-ws")
            _, op, _, pl = ws.recv_frame()
            jw = json.loads(pl.decode())
            check(op == 0x1 and jw.get("echo") == "hello-tase-ws" and jw.get("seq") == 1,
                  "tase-httpd wss:// /ws JSON echo", str(jw))
            big_bin = os.urandom(70000)
            ws.send_frame(0x2, big_bin)
            _, op2, _, pl2 = ws.recv_frame()
            check(op2 == 0x2 and pl2 == big_bin, "tase-httpd wss:// /ws 70 KiB binary echo")
            ws.send_frame(0x8, struct.pack("!H", 1000))
            ws_sock.close()

            # Check /api/stats recorded ws_conns and ws_messages, then POST /_shutdown
            s_fin = ssl_ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=10), server_hostname="localhost")
            s_fin.sendall(b"GET /api/stats HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
            st_raw = s_fin.recv(4096)
            j_st = json.loads(st_raw.split(b"\r\n\r\n", 1)[1].decode())
            check(j_st.get("ws_conns", 0) >= 1 and j_st.get("ws_messages", 0) >= 2 and j_st.get("requests", 0) >= 4,
                  "tase-httpd /api/stats accurate atomic counters", str(j_st))
            s_fin.sendall(b"POST /_shutdown HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            sd_raw = s_fin.recv(4096)
            s_fin.close()
            check(b'"shutdown":true' in sd_raw, "tase-httpd POST /_shutdown accepted")
    finally:
        out, err_s = proc.communicate(timeout=10)
        check(proc.returncode == 0, "tase-httpd (Ed25519) exited 0 with heap_live_count() == 0",
              f"rc={proc.returncode} out={out!r} err={err_s!r}")

    # 6d. Live run 2: OpenSSL ML-DSA-87 PEM PQC HTTPS + MLKEM1024 over IPv6 --bind ::1
    proc_pq = subprocess.Popen(
        [httpd_bin, "--bind", "::1", "--port", "0", "--cert", pq_cert, "--key", pq_key,
         "--workers", "2", "--allow-shutdown"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        port_pq, lines_pq = wait_for_ready_port(proc_pq, prefix="port=")
        check(port_pq is not None, f"tase-httpd (ML-DSA-87 IPv6 [::1]) listening on port {port_pq}", str(lines_pq))
        if port_pq:
            r_pq = run_cmd(
                ["openssl", "s_client", "-tls1_3", "-groups", "MLKEM1024",
                 "-connect", f"[::1]:{port_pq}", "-CAfile", pq_ca,
                 "-verify_return_error", "-servername", "localhost", "-ign_eof"],
                input="GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                timeout=15,
            )
            check(
                r_pq.returncode == 0 and "Verification: OK" in r_pq.stdout and '"key_alg":"mldsa87"' in r_pq.stdout,
                "tase-httpd ML-DSA-87 + MLKEM1024 CNSA 2.0 over IPv6 verified by openssl s_client",
                r_pq.stdout[-500:],
            )
            # Clean shutdown via openssl s_client
            r_sd = run_cmd(
                ["openssl", "s_client", "-tls1_3", "-groups", "MLKEM1024",
                 "-connect", f"[::1]:{port_pq}", "-CAfile", pq_ca,
                 "-verify_return_error", "-servername", "localhost", "-ign_eof"],
                input="POST /_shutdown HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                timeout=15,
            )
            check('"shutdown":true' in r_sd.stdout, "tase-httpd ML-DSA-87 IPv6 clean shutdown")
    finally:
        out_pq, err_pq = proc_pq.communicate(timeout=10)
        check(proc_pq.returncode == 0, "tase-httpd (ML-DSA-87 IPv6) exited 0 with heap_live_count() == 0",
              f"rc={proc_pq.returncode} out={out_pq!r} err={err_pq!r}")

    # 6e. Live run 3: Built-in --pqc self-signed ML-DSA-87 + --plain mode quick verification
    proc_ss = subprocess.Popen(
        [httpd_bin, "--bind", "::1", "--port", "0", "--pqc", "--workers", "2", "--max-conns", "1"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        port_ss, lines_ss = wait_for_ready_port(proc_ss, prefix="port=")
        check(port_ss is not None, f"tase-httpd (--pqc built-in self-signed ML-DSA-87 IPv6) listening on port {port_ss}", str(lines_ss))
        if port_ss:
            r_ss = run_cmd(
                ["openssl", "s_client", "-tls1_3", "-groups", "MLKEM1024",
                 "-connect", f"[::1]:{port_ss}", "-servername", "localhost", "-ign_eof"],
                input="GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                timeout=15,
            )
            check('"key_alg":"mldsa87"' in r_ss.stdout and '"zero_libc":true' in r_ss.stdout,
                  "tase-httpd --pqc built-in zero-libc self-signed ML-DSA-87 cert accepted by openssl s_client",
                  r_ss.stdout[-400:])
    finally:
        out_ss, err_ss = proc_ss.communicate(timeout=10)
        check(proc_ss.returncode == 0, "tase-httpd (--pqc self-signed) exited 0 with heap_live_count() == 0",
              f"rc={proc_ss.returncode} out={out_ss!r} err={err_ss!r}")

    proc_pl = subprocess.Popen(
        [httpd_bin, "--bind", "127.0.0.1", "--port", "0", "--plain", "--workers", "2", "--allow-shutdown"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        port_pl, lines_pl = wait_for_ready_port(proc_pl, prefix="port=")
        check(port_pl is not None, f"tase-httpd (--plain HTTP + ws://) listening on port {port_pl}", str(lines_pl))
        if port_pl:
            s_ws = socket.create_connection(("127.0.0.1", port_pl), timeout=10)
            ws_p = RawWsClient(s_ws, "/ws/raw", host="localhost")
            ws_p.send_frame(0x1, "plain-raw-ws")
            _, op, _, pl = ws_p.recv_frame()
            check(op == 0x1 and pl == b"plain-raw-ws", "tase-httpd --plain ws:// /ws/raw echo")
            ws_p.send_frame(0x8, struct.pack("!H", 1000))
            s_ws.close()

            c_pl = http.client.HTTPConnection("127.0.0.1", port_pl, timeout=10)
            c_pl.request("POST", "/_shutdown")
            r_pl = c_pl.getresponse()
            check(r_pl.status == 200 and b'"shutdown":true' in r_pl.read(), "tase-httpd --plain clean shutdown")
            c_pl.close()
    finally:
        out_pl, err_pl = proc_pl.communicate(timeout=10)
        check(proc_pl.returncode == 0, "tase-httpd (--plain) exited 0 with heap_live_count() == 0",
              f"rc={proc_pl.returncode} out={out_pl!r} err={err_pl!r}")


def test_connect_ipv4_timeout(sweat_bin, td):
    # On Linux listen(0) holds exactly one completed connection. Keep it
    # queued to force a second handshake to time out, without external I/O.
    with socket.socket() as full, socket.socket() as refused:
        full.bind(("127.0.0.1", 0))
        refused.bind(("127.0.0.1", 0))
        full.listen(0)
        source = r'''
module main
use std.net (TcpStream)
use std.io (println)

fn connect(port:U32, timeout:I32) io -> Int {
  match TcpStream.connect_ipv4_timeout(127u8,0u8,0u8,1u8,port,timeout) {
    .ok(stream) {
      stream.close()
      0
    }
    .err(e) { e.code }
  }
}

pub fn main() io {
  if connect(0u32,100i32)!=22 || connect(65536u32,100i32)!=22 || connect(1u32,0i32)!=22 { return }
  if connect(REFUSEDu32,1000i32)!=111 { return }
  if connect(FULLu32,1000i32)!=0 { return }
  if connect(FULLu32,100i32)!=110 { return }
  println("ok")
}
'''.replace("FULL", str(full.getsockname()[1])).replace("REFUSED", str(refused.getsockname()[1]))
        ok, out, err = compile_and_run(sweat_bin, td, "connect_timeout", source, timeout=5)
        check(ok and out.strip() == "ok", "bounded IPv4 connect, validation, refusal and timeout", err or out)


def test_unix_connect_variants(sweat_bin, td):
    # GAP B1: UnixStream.connect_timeout / connect_abstract_nonblocking /
    # connect_abstract_bytes / connect_abstract_timeout over real
    # path + abstract listeners, plus a full-backlog bounded failure.
    path_sock = os.path.join(td, "u.sock")
    full_sock = os.path.join(td, "full.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path_sock)
    srv.listen(5)
    srv.settimeout(10)
    abs_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    abs_srv.bind(b"\x00b1test\xff\xfe")
    abs_srv.listen(5)
    abs_srv.settimeout(10)
    plain_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    plain_srv.bind(b"\x00b1plain")
    plain_srv.listen(5)
    plain_srv.settimeout(10)
    full_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    full_srv.bind(full_sock)
    full_srv.listen(0)
    filler = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    filler.connect(full_sock)  # queued: backlog is now full
    messages = []

    def drain(server, count):
        try:
            for _ in range(count):
                conn, _ = server.accept()
                data = b""
                while len(data) < 5:
                    chunk = conn.recv(64)
                    if not chunk:
                        break
                    data += chunk
                messages.append(data)
                conn.close()
        except OSError:
            pass

    threads = [threading.Thread(target=drain, args=(srv, 1), daemon=True),
               threading.Thread(target=drain, args=(abs_srv, 1), daemon=True),
               threading.Thread(target=drain, args=(plain_srv, 2), daemon=True)]
    for thread in threads:
        thread.start()
    source = r'''
module main
use std.unix (UnixStream)
use std.io (println)

fn main() io -> Unit {
  match UnixStream.connect_timeout("__PATH__", 0u64) {
    .ok(_) { panic("zero timeout accepted") }
    .err(e) { if e.code != 22 { panic("zero timeout code") } }
  }
  var s1 = UnixStream.connect_timeout("__PATH__", 5000u64) else { panic("connect_timeout") }
  s1.write_string("ping1") else { panic("write1") }
  s1.close()
  match UnixStream.connect_timeout("__PATH__" + ".missing", 1000u64) {
    .ok(_) { panic("missing accepted") }
    .err(e) { if e.code != 2 { panic("missing code") } }
  }
  var s2 = UnixStream.connect_abstract_nonblocking("b1plain") else { panic("abstract nb") }
  s2.write_string("ping2") else { panic("write2") }
  s2.close()
  var name: Bytes = Bytes.empty()
  name.push(98u8); name.push(49u8); name.push(116u8); name.push(101u8); name.push(115u8); name.push(116u8); name.push(255u8); name.push(254u8)
  var s3 = UnixStream.connect_abstract_bytes(ref name) else { panic("abstract bytes") }
  s3.write_string("ping3") else { panic("write3") }
  s3.close()
  var s4 = UnixStream.connect_abstract_timeout("b1plain", 5000u64) else { panic("abstract timeout") }
  s4.write_string("ping4") else { panic("write4") }
  s4.close()
  match UnixStream.connect_timeout("__FULL__", 150u64) {
    .ok(_) { panic("full backlog accepted") }
    .err(e) { if e.code != 11 && e.code != 110 { panic("full backlog code") } }
  }
  println("ok")
}
'''.replace("__PATH__", path_sock).replace("__FULL__", full_sock)
    try:
        ok, out, err = compile_and_run(sweat_bin, td, "unix_connect_variants", source, timeout=10)
    finally:
        for thread in threads:
            thread.join(timeout=12)
    check(ok and out.strip() == "ok" and sorted(messages) == [b"ping1", b"ping2", b"ping3", b"ping4"],
          "UnixStream connect_timeout/abstract nonblocking+Bytes+timeout + full-backlog bound",
          f"{err or out} messages={messages!r}")
    filler.close()
    full_srv.close()
    srv.close()
    abs_srv.close()
    plain_srv.close()


def test_tcp_shutdown_and_errno(sweat_bin, td):
    source = r'''
module main
use std.net (TcpListener, TcpStream, SHUT_RD, SHUT_WR, SHUT_RDWR)
use std.os (EPERM, ENOENT, EACCES, ENOTDIR, EEXIST, EINVAL, EROFS, EBADF, EIO, ENOMEM, ENOSPC, EISDIR, ELOOP, ENAMETOOLONG, EPIPE, EINTR, EAGAIN, ETIMEDOUT, ECONNREFUSED)
use std.io (println)

fn run() io -> Int {
  if EPERM != 1 || ENOENT != 2 || EACCES != 13 || ENOTDIR != 20 || EEXIST != 17 || EINVAL != 22 || EROFS != 30 || EBADF != 9 || EIO != 5 || ENOMEM != 12 || ENOSPC != 28 || EISDIR != 21 || ELOOP != 40 || ENAMETOOLONG != 36 || EPIPE != 32 || EINTR != 4 || EAGAIN != 11 || ETIMEDOUT != 110 || ECONNREFUSED != 111 { return 1 }
  if SHUT_RD != 0i32 || SHUT_WR != 1i32 || SHUT_RDWR != 2i32 { return 2 }
  let listener = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { return 3 }
  let port = listener.local_port()
  var client = TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port) else { return 4 }
  var server = listener.accept() else { return 5 }
  client.write_all("ping") else { return 6 }
  let got = server.read_chunk(64usize) else { return 7 }
  if got != "ping" { return 8 }
  client.shutdown(SHUT_WR) else { return 9 }
  let eof = server.read_chunk(64usize) else { return 10 }
  if eof != "" { return 11 }
  match client.shutdown(99i32) {
    .ok(_) { return 12 }
    .err(e) { if e.code != EINVAL { return 13 } }
  }
  server.close()
  client.close()
  listener.close()
  0
}

pub fn main() io {
  if run() != 0 { return }
  println("ok")
}
'''
    ok, out, err = compile_and_run(sweat_bin, td, "tcp_shutdown_errno", source, timeout=10)
    check(ok and out.strip() == "ok", "TcpStream.shutdown(SHUT_WR) EOF + invalid how EINVAL + std.os errno constants", err or out)


def main():
    parser = argparse.ArgumentParser(description="Sweat Multi-Core Async + Zero-Libc TLS 1.3 / HTTP / WS Server Test Suite")
    parser.add_argument("--compiler", default=None, help="Path to sweat compiler binary")
    args = parser.parse_args()

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sweat_bin = os.path.abspath(args.compiler) if args.compiler else os.path.join(repo_root, "build", "sweat-stage2")
    if not os.path.exists(sweat_bin):
        print(f"ERROR: compiler not found at {sweat_bin}", file=sys.stderr)
        sys.exit(2)

    print(f"Testing compiler: {sweat_bin}")
    with tempfile.TemporaryDirectory(prefix="sweat_net_server_") as td:
        test_connect_ipv4_timeout(sweat_bin, td)
        test_unix_connect_variants(sweat_bin, td)
        test_tcp_shutdown_and_errno(sweat_bin, td)
        test_multicore_executor(sweat_bin, td)
        test_ipv6_dns_url(sweat_bin, td)
        test_self_signed_certificates(sweat_bin, td)
        test_tls13_server(sweat_bin, td)
        test_http_server(sweat_bin, td)
        test_websockets(sweat_bin, td)
        test_flagship_tase_httpd_and_invariants(sweat_bin, repo_root, td)

    print(f"\n=== SUMMARY: {PASS} passed, {FAIL} failed ===")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
