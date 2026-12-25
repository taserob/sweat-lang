"""Exercise the private std.quic codec, optionally measuring retained state on Linux."""
import argparse
from pathlib import Path
import re
import statistics
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def codec():
    # Keep the wire tests independent of the HTTP/3 transport without
    # adding any public API that can bypass connection negotiation.
    def embedded(name):
        src = (ROOT / "compiler/src" / f"stdlib_{name}.swt").read_text()
        return "".join(re.findall(r'r###"(.*?)"###\)', src, flags=re.S))

    src = embedded("proto")
    return (
        "module main\nuse std.io (println, read_line)\nuse std.env (args)\n"
        "use std.pqc (bytes_to_hex, bytes_from_hex)\n"
        "use std.quic (QuicError, VarIntDec, varint_decode, H3_SETTING_QPACK_MAX_TABLE_CAPACITY, Http3Header, QUIC_VARINT_MAX)\n"
        "use std.rt (to_u8, to_u32, to_u64, to_usize, to_int, heap_live_count, str_ptr, str_len, load_u8, store_u8, wrapping_add, wrapping_sub, addr_of, copy_bytes, str_from_parts, heap_alloc)\n"
        "fn q_bytes_slice(ref bs: Bytes, start: USize, end: USize) -> Bytes {\n"
        "  if start >= end || start >= bs.len() { return Bytes.empty() }\n"
        "  bs.copy_range(start, wrapping_sub(end, start))\n"
        "}\n"
        "fn core_copy_string(p: RawPtr, n: USize) unsafe -> String {\n"
        "  let buf = heap_alloc(wrapping_add(n, 1usize))\n"
        "  if n > 0usize { copy_bytes(buf, p, n) }\n"
        "  store_u8(buf, n, 0u8)\n"
        "  str_from_parts(buf, n)\n"
        "}\n"
        + src[src.index("fn qpack_static_entry"):src.index("pub fn h3_encode_frame")]
        + src[src.index("fn h3_peer_capacity"):src.index("pub struct Http3Connection")]
        + embedded("qpack_encode") + embedded("qpack_decode")
    )


PROGRAM = r'''
fn sample(i: USize) -> List[Http3Header] {
  var hs: List[Http3Header] = List.empty()
  hs.push(Http3Header(name: "user-agent", value: "Sweat client release {i}"))
  hs.push(Http3Header(name: "accept-language", value: "en-US,en;q=0.7"))
  hs.push(Http3Header(name: "Authorization", value: "Bearer private"))
  hs.push(Http3Header(name: "Proxy-Authorization", value: "private proxy"))
  hs.push(Http3Header(name: "Cookie", value: "private cookie"))
  hs.push(Http3Header(name: "Set-Cookie", value: "private response"))
  hs.push(Http3Header(name: "X-API-Key", value: "private key"))
  hs.push(Http3Header(name: "X-Custom", value: "private custom"))
  hs
}

fn probe() io fails QuicError {
  let hs = sample(0usize)
  var s = QpackSender.new()
  let (fixed, empty) = s.encode(0u64, hs)?
  assert empty.len() == 0usize
  s.capacity = 4096u64
  let (first, instructions) = s.encode(4u64, hs)?
  assert bytes_to_hex(first) == bytes_to_hex(fixed) && s.entries.len() == 2usize
  let (early, none) = s.encode(8u64, hs)?
  assert bytes_to_hex(early) == bytes_to_hex(fixed) && none.len() == 0usize && s.references == 0u64
  assert s.feedback(bytes_from_hex("00")).is_err()
  assert s.feedback(bytes_from_hex("03")).is_err()
  s.feedback(bytes_from_hex("02"))?
  let (warm, again) = s.encode(12u64, hs)?
  assert again.len() == 0usize && s.references == 2u64
  assert warm.len() < fixed.len() && warm[0usize] == 3u8
  assert s.feedback(bytes_from_hex("80")).is_err()
  s.feedback(bytes_from_hex("8c"))?
  assert s.feedback(bytes_from_hex("8c")).is_err()
  let _ = s.encode(132u64, hs)?
  s.feedback(bytes_from_hex("ff"))?
  assert s.outstanding.len() == 1usize
  s.feedback(bytes_from_hex("05"))?
  assert s.outstanding.len() == 0usize
  let _ = s.encode(16u64, hs)?
  s.feedback(bytes_from_hex("50"))?
  assert s.outstanding.len() == 0usize
  let (change, delta) = s.encode(20u64, sample(1usize))?
  assert delta.len() == 0usize && change.len() > warm.len()
  assert s.entries.len() == 2usize && s.references == 7u64
  var tiny = QpackSender.new()
  tiny.capacity = 32u64
  let (small, no_ins) = tiny.encode(0u64, hs)?
  assert bytes_to_hex(small) == bytes_to_hex(fixed) && no_ins.len() == 0usize
  assert h3_peer_capacity(bytes_from_hex("014fff0700"))? == 4095u64
  assert h3_peer_capacity(bytes_from_hex("01000101")).is_err()
  assert h3_peer_capacity(bytes_from_hex("01")).is_err()
  println(bytes_to_hex(instructions))
  println(bytes_to_hex(first))
  println(bytes_to_hex(warm))
  println(bytes_to_hex(change))
}

struct State {
  tx: QpackSender
  rx: QpackReceiver
}

fn hold(cap: U64) io fails QuicError {
  var sessions: List[State] = List.with_capacity(8192usize)
  for i in 0usize..8192usize {
    var tx = QpackSender.new()
    tx.capacity = cap
    var rx = QpackReceiver.new(cap)
    let hs = sample(i)
    let (_, ins) = tx.encode(0u64, hs)?
    if ins.len() > 0usize {
      let feedback = rx.feed(ins)?
      tx.feedback(feedback)?
    }
    let (block, _) = tx.encode(4u64, hs)?
    let (fields, ack) = rx.decode(block, 4u64)?
    assert fields.len() == hs.len()
    if ack.len() > 0usize { tx.feedback(ack)? }
    sessions.push(State(tx: tx, rx: rx))
  }
  println("ready {sessions[0usize].tx.used} {sessions[0usize].rx.used()}")
  let _ = read_line() else panic("barrier")
  assert sessions.len() == 8192usize
}

fn main() io {
  let argv = args()
  let before = heap_live_count()
  if argv.len() == 1usize {
    match probe() { .ok(_) {} .err(e) { panic(e.message) } }
  } else {
    let cap = if argv[1usize] == "dynamic" { 4096u64 } else { 0u64 }
    match hold(cap) { .ok(_) {} .err(e) { panic(e.message) } }
  }
  assert heap_live_count() == before
}
'''


def measure(exe, mode):
    with subprocess.Popen([exe, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as child:
        ready = child.stdout.readline()
        assert ready.startswith("ready "), ready
        rollup = Path(f"/proc/{child.pid}/smaps_rollup").read_text()
        private = sum(int(line.split()[1]) for line in rollup.splitlines()
                      if line.startswith(("Private_Clean:", "Private_Dirty:")))
        child.communicate("\n", timeout=10)
        assert child.returncode == 0
        return private * 1024 / 8192


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    p.add_argument("--measure", action="store_true")
    p.add_argument("--interop", action="store_true")
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="qpack-sender-") as tmp:
        source = Path(tmp) / "main.swt"
        source.write_text(codec() + PROGRAM)
        exe = Path(tmp) / "probe"
        subprocess.run([args.compiler, "build", source, "--no-cache", "--human",
                        "--release", "-o", exe], check=True)
        lines = subprocess.check_output([exe], text=True, timeout=15).splitlines()
        ins, first, warm, changed = map(bytes.fromhex, lines)
        assert b"private" not in ins and b"private" in warm
        assert ins == (b"\x3f\xe1\x1f\x4auser-agent\x16Sweat client release 0"
                       b"\x4faccept-language\x0een-US,en;q=0.7"), ins
        print("QPACK: only two allowed insertions, no private values, field bytes",
              len(first), "->", len(warm), "encoder bytes", len(ins))
        if args.interop:
            import pylsqpack
            peer = pylsqpack.Decoder(4096, 0)
            _, original = peer.feed_header(4, first)
            assert peer.feed_encoder(ins) == []
            ack, decoded = peer.feed_header(12, warm)
            assert ack == b"\x8c" and decoded == original
            _, different = peer.feed_header(20, changed)
            assert different[0][1].endswith(b"1") and different[1:] == original[1:]
            print("pylsqpack decoded cold, warm and changed field sections")
        if args.measure:
            for mode in ("fixed", "dynamic"):
                samples = [measure(exe, mode) for _ in range(5)]
                print(mode, "private bytes per retained codec pair, median",
                      statistics.median(samples), "samples", samples)


if __name__ == "__main__":
    main()
