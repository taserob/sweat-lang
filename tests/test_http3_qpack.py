"""HTTP/3 policy negotiation on real loopback QUIC connections."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from test_net_server import make_ca_and_leaf


PROGRAM = r'''module main
use std.env (args)
use std.fs (read_to_string)
use std.io (println)
use std.quic (Http3Client, Http3Server, Http3Header, QpackMode, QpackStats)
use std.rt (heap_live_count)
use std.thread (Thread)
use std.tls (TlsConfig, TlsServerConfig)

fn verify(ref stats: QpackStats, active: Bool) {
  assert stats.header_bytes > 0u64
  if active {
    assert stats.references > 0u64
    assert stats.instruction_bytes > 0u64
    assert stats.encoder_bytes > 0u64 && stats.encoder_bytes < 100u64
    assert stats.decoder_bytes > 0u64 && stats.decoder_bytes < 100u64
  } else {
    assert stats.references == 0u64 && stats.instruction_bytes == 0u64
    assert stats.encoder_bytes == 0u64 && stats.decoder_bytes == 0u64
  }
}

fn exchange(client_mode: QpackMode, server_mode: QpackMode, active: Bool) io {
  let argv = args()
  let ca = read_to_string(argv[1usize]) else panic("ca")
  let cert = read_to_string(argv[2usize]) else panic("cert")
  let key = read_to_string(argv[3usize]) else panic("key")
  var config = TlsServerConfig.from_pem(cert, key) else panic("config")
  config.alpn_protocols.push("h3")
  var server = Http3Server.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32, config) else panic("bind")
  let port = server.local_port()
  let client = Thread.start(fn() io -> Int {
    var cfg = TlsConfig.with_ca_pem("localhost", ca)
    cfg.alpn_protocols.push("h3")
    var c = Http3Client.connect_ipv4_with_qpack(127u8, 0u8, 0u8, 1u8, port, cfg, client_mode, 4000u32) else panic("connect")
    for i in 0usize..8usize {
      var h: List[Http3Header] = List.empty()
      h.push(Http3Header(name: "user-agent", value: "Sweat integration test"))
      h.push(Http3Header(name: "authorization", value: "Bearer test-{i}"))
      h.push(Http3Header(name: "cookie", value: "session=test"))
      let r = match c.request("GET", "localhost", "/{i}", h, Bytes.empty(), 4000u32) {
        .ok(v) { v } .err(e) { panic(e.message) }
      }
      assert r.status == 200 && r.headers.len() == 2usize
      assert r.headers[0usize].value == "Sweat test service"
      assert r.headers[1usize].value == "id=synthetic-{i}"
    }
    assert c.peer_settings_received()
    verify(c.qpack_stats(), active)
    c.close()
    0
  })
  var s = server.accept_with_qpack(server_mode, 4000u32) else panic("accept")
  for i in 0usize..8usize {
    let q = match s.recv_request(4000u32) {
      .ok(v) { v } .err(e) { panic(e.message) }
    }
    assert q.path == "/{i}" && q.headers.len() == 3usize
    assert q.headers[0usize].value == "Sweat integration test"
    assert q.headers[1usize].value == "Bearer test-{i}"
    assert q.headers[2usize].value == "session=test"
    var h: List[Http3Header] = List.empty()
    h.push(Http3Header(name: "server", value: "Sweat test service"))
    h.push(Http3Header(name: "set-cookie", value: "id=synthetic-{i}"))
    let _ = s.send_response(q.stream_id, 200, h, Bytes.empty(), 4000u32) else panic("send")
  }
  verify(s.qpack_stats(), active)
  assert client.join() == 0
  s.close()
}

fn main() io {
  let before = heap_live_count()
  exchange(QpackMode.fixed, QpackMode.fixed, false)
  exchange(QpackMode.dynamic, QpackMode.fixed, false)
  exchange(QpackMode.fixed, QpackMode.dynamic, false)
  exchange(QpackMode.dynamic, QpackMode.dynamic, true)
  assert heap_live_count() == before
  println("QPACK_OK")
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-qpack-") as tmp:
        root = Path(tmp)
        certs = make_ca_and_leaf(tmp, "ed25519", "h3")
        source = root / "main.swt"
        source.write_text(PROGRAM)
        for mode in ("--release", "--no-opt"):
            exe = root / "test"
            subprocess.run([args.compiler, "build", source, "--human", "--no-cache",
                            mode, "-o", exe], check=True, timeout=120)
            out = subprocess.check_output([exe, *certs], text=True, timeout=45)
            assert out.strip() == "QPACK_OK", out
            print(mode, "all four QPACK mode pairs, 32 HTTP/3 exchanges, zero live heap delta")


if __name__ == "__main__":
    main()
