"""Exercise the Sweat Redis client over local sockets and an isolated Redis or Valkey server."""

import argparse
import json
from pathlib import Path
import shutil
import socket
from statistics import median
import subprocess
import tempfile
import time

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''module check_redis.main
use std.env (args)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, to_u32)
use std.time (monotonic_ns)
use redis (Client, Command, RedisError, Reply)

fn expect[T](result: Result[T, RedisError], wanted: RedisError) {
  match result {
    .ok(_) { panic("unexpected success") }
    .err(e) { assert e == wanted }
  }
}

fn simple(reply: Reply, wanted: String) {
  match reply {
    .simple(value) { assert value == wanted }
    _ { panic("expected simple string") }
  }
}

fn bulk(reply: Reply, wanted: String) {
  match reply {
    .bulk(value) { assert value == wanted }
    _ { panic("expected bulk string") }
  }
}

fn integer(reply: Reply, wanted: Int) {
  match reply {
    .integer(n) { assert n == wanted }
    _ { panic("expected integer") }
  }
}

fn check_batch(inout client: Client) io {
  let binary = "a\0b\r\n*1\r\n$4\r\nPING\r\n" + String.from_byte(255u8)
  var batch: List[Command] = List.empty()
  batch.push(Command.new("SET").arg("key").arg(binary))
  batch.push(Command.new("INCR").arg("key"))
  batch.push(Command.new("MGET").arg("key").arg("missing"))
  batch.push(Command.new("INCR").arg("count"))
  batch.push(Command.new("ECHO").arg(""))
  let replies = client.pipeline(batch) else panic("pipeline")
  assert replies.len() == 5usize
  simple(replies[0usize], "OK")
  match replies[1usize] {
    .error(msg) { assert msg.starts_with("ERR ") }
    _ { panic("expected server error") }
  }
  match replies[2usize] {
    .array(parts) {
      assert parts.len() == 2usize
      bulk(parts[0usize], binary)
      match parts[1usize] {
        .null_bulk {}
        _ { panic("expected null") }
      }
    }
    _ { panic("expected array") }
  }
  integer(replies[3usize], 1)
  bulk(replies[4usize], "")
  let ping = client.execute(Command.new("PING")) else panic("reusing connection")
  simple(ping, "PONG")
  simple(replies[0usize], "OK")
}

fn check_array(inout client: Client) io {
  let root = client.execute(Command.new("EXEC")) else panic("nested response")
  match root {
    .array(items) {
      assert items.len() == 3usize
      match items[0usize] {
        .array(children) {
          assert children.len() == 2usize
          integer(children[0usize], Int.min)
          integer(children[1usize], Int.max)
        }
        _ { panic("expected nested array") }
      }
      match items[1usize] {
        .null_array {}
        _ { panic("expected null array") }
      }
      match items[2usize] {
        .array(empty) { assert empty.len() == 0usize }
        _ { panic("expected empty array") }
      }
    }
    _ { panic("expected array") }
  }
}

fn check_limits(inout client: Client) io {
  var bad: List[Command] = List.empty()
  expect(client.pipeline(bad), RedisError.invalid)
  bad.push(Command.new("SET").arg("name").arg("secret"))
  bad.push(Command.new("ClIent").arg("reply").arg("OFF"))
  expect(client.pipeline(bad), RedisError.invalid)
  expect(client.execute(Command.new("MONITOR")), RedisError.invalid)
  expect(client.execute(Command.new("sUbScRiBe")), RedisError.invalid)
  expect(client.execute(Command.new("PING\0")), RedisError.invalid)
  expect(client.execute(Command.new("")), RedisError.invalid)
  expect(client.execute(Command.new("PING\r\n")), RedisError.invalid)
  for _i in 0..4096 { bad.push(Command.new("PING")) }
  expect(client.pipeline(bad), RedisError.limit)
  var payload = "a"
  for _i in 0..23 { payload = payload + payload }
  expect(client.execute(Command.new("ECHO").arg(payload)), RedisError.limit)
  assert client.is_open()
  let ping = client.execute(Command.new("PING")) else panic("invalid batch sent")
  simple(ping, "PONG")
}

fn check_large(inout client: Client) io {
  var payload = "a\0"
  for _i in 0..20 { payload = payload + payload }
  let answer = client.execute(Command.new("ECHO").arg(payload)) else panic("large payload")
  bulk(answer, payload)
  client.trim()
  var batch: List[Command] = List.empty()
  for _i in 0..4096 { batch.push(Command.new("PING")) }
  let replies = client.pipeline(batch) else panic("large pipeline")
  assert replies.len() == 4096usize
  for i in 0usize..replies.len() { simple(replies[i], "PONG") }
}

fn check_duplex(inout client: Client) io {
  var payload = "w"
  for _ in 0..21 { payload = payload + payload }
  var commands: List[Command] = List.empty()
  commands.push(Command.new("GET").arg("a"))
  commands.push(Command.new("SET").arg("b").arg(payload))
  let rows = client.pipeline(commands) else panic("bidirectional pipeline stalled")
  var expected = "r"
  for _ in 0..20 { expected = expected + expected }
  bulk(rows[0usize], expected)
  simple(rows[1usize], "OK")
  simple(client.execute(Command.new("PING")) else panic("after duplex"), "PONG")
}

fn check_dense(inout client: Client) io {
  let before = heap_alloc_count()
  let reply = client.execute(Command.new("EXEC")) else panic("dense array")
  // The result list grows geometrically. No per-number heap allocation.
  assert heap_alloc_count() - before < 64u64
  match reply {
    .array(items) {
      assert items.len() == 4096usize
      for i in 0usize..2048usize {
        integer(items[i * 2usize], -42)
        match items[i * 2usize + 1usize] {
          .null_bulk {}
          _ { panic("expected null bulk") }
        }
      }
    }
    _ { panic("expected dense array") }
  }
}

fn bench(inout client: Client, width: USize, name: String) io {
  var batch: List[Command] = List.empty()
  for _i in 0usize..width {
    if name == "PING" { batch.push(Command.new(name)) }
    else { batch.push(Command.new(name).arg("missing")) }
  }
  let allocs = heap_alloc_count()
  let start = monotonic_ns()
  for _i in 0usize..(4096usize / width) {
    let replies = client.pipeline(batch) else panic("benchmark pipeline")
    assert replies.len() == width
    if name == "PING" {
      for j in 0usize..width { simple(replies[j], "PONG") }
    } else {
      for j in 0usize..width { integer(replies[j], 0) }
    }
  }
  let ns = monotonic_ns() - start
  let allocations = heap_alloc_count() - allocs
  println("{name} {width} {ns} {allocations}")
}

fn check() io {
  let argv = args()
  let mode = argv[1usize]
  let endpoint = argv[2usize]
  if mode == "tcp" {
    let port = endpoint.parse_int() else panic("port")
    var tcp = Client.local(to_u32(port), 2000u64) else panic("connect tcp")
    check_batch(inout tcp)
    return
  }
  if mode == "refused" {
    let port = endpoint.parse_int() else panic("port")
    assert Client.local(to_u32(port), 2000u64).is_err()
    return
  }
  if mode == "invalid" {
    assert Client.local(0u32, 1000u64).is_err()
    assert Client.local(65536u32, 1000u64).is_err()
    assert Client.local(1u32, 0u64).is_err()
    assert Client.unix("/tmp/inv\0alid", 1000u64).is_err()
    assert Client.unix("relative", 1000u64).is_err()
    assert Client.unix(endpoint, 3600001u64).is_err()
    assert Client.unix(endpoint, 1000u64).is_err()
    return
  }
  let timeout = if mode == "timeout" || mode == "backpressure" { 60u64 } else { 5000u64 }
  var client = Client.unix(endpoint, timeout) else panic("connect unix")
  if mode == "bench" {
    for _i in 0..BENCH_ROUNDS {
      bench(inout client, 1usize, "PING")
      bench(inout client, 128usize, "PING")
      bench(inout client, 128usize, "EXISTS")
    }
  } else if mode == "real" {
    check_batch(inout client)
    check_limits(inout client)
    check_large(inout client)
  } else if mode == "limits" {
    check_limits(inout client)
  } else if mode == "array" {
    check_array(inout client)
  } else if mode == "batch" {
    check_batch(inout client)
  } else if mode == "duplex" {
    check_duplex(inout client)
  } else if mode == "dense" {
    check_dense(inout client)
  } else if mode == "backpressure" {
    var payload = "a"
    for _i in 0..22 { payload = payload + payload }
    expect(client.execute(Command.new("ECHO").arg(payload)), RedisError.timeout)
    assert !client.is_open()
  } else {
    let answer = client.execute(Command.new("PING"))
    if mode == "timeout" {
      expect(answer, RedisError.timeout)
    } else if mode == "limit" {
      expect(answer, RedisError.limit)
    } else if mode == "closed" {
      expect(answer, RedisError.closed)
    } else {
      expect(answer, RedisError.protocol)
    }
    assert !client.is_open()
  }
  client.close()
  client.close()
  client.trim()
  assert !client.is_open()
  expect(client.execute(Command.new("PING")), RedisError.closed)
}

fn main() io {
  check()
  assert heap_live_count() == 0
}
'''


def frame(*args):
    def bulk(arg):
        return b'$%d\r\n' % len(arg) + arg + b'\r\n'
    return b'*%d\r\n' % len(args) + b''.join(map(bulk, args))


def receive(peer, expected):
    data = bytearray()
    while len(data) < len(expected):
        chunk = peer.recv(len(expected) - len(data))
        if not chunk:
            break
        data.extend(chunk)
    assert data == expected, (data[:256], expected[:256])


def duplex(peer):
    # Send a response larger than the socket buffers before reading the
    # next command. A client waiting only for writable space will stall.
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
    receive(peer, frame(b'GET', b'a'))
    peer.sendall(b'$1048576\r\n' + b'r' * (1 << 20) + b'\r\n')
    receive(peer, frame(b'SET', b'b', b'w' * (1 << 21)))
    peer.sendall(b'+OK\r\n')
    receive(peer, frame(b'PING'))
    peer.sendall(b'+PONG\r\n')


def fixture(runner, directory, mode, response=b''):
    family = socket.AF_INET if mode == 'tcp' else socket.AF_UNIX
    with socket.socket(family) as listener:
        if mode == 'tcp':
            listener.bind(('127.0.0.1', 0))
            endpoint = str(listener.getsockname()[1])
        else:
            endpoint = str(directory / 'mock.sock')
            Path(endpoint).unlink(missing_ok=True)
            listener.bind(endpoint)
        listener.listen(1)
        listener.settimeout(3)
        with subprocess.Popen([*runner, mode, endpoint]) as app:
            with listener.accept()[0] as peer:
                peer.settimeout(3)
                if mode in ('batch', 'tcp'):
                    value = b'a\x00b\r\n*1\r\n$4\r\nPING\r\n\xff'
                    request = (frame(b'SET', b'key', value) + frame(b'INCR', b'key')
                               + frame(b'MGET', b'key', b'missing') + frame(b'INCR', b'count')
                               + frame(b'ECHO', b''))
                    # Receive all commands before answering any of them.
                    receive(peer, request)
                    replies = (b'+OK\r\n-ERR integer\r\n*2\r\n$%d\r\n' % len(value) + value
                               + b'\r\n$-1\r\n:1\r\n$0\r\n\r\n')
                    if mode == 'batch':
                        for byte in replies:
                            peer.sendall(bytes([byte]))
                            time.sleep(.0005)
                    else:
                        peer.sendall(replies)
                    receive(peer, frame(b'PING'))
                    peer.sendall(b'+PONG\r\n')
                elif mode == 'duplex':
                    duplex(peer)
                elif mode == 'dense':
                    receive(peer, frame(b'EXEC'))
                    peer.sendall(b'*4096\r\n' + b':-42\r\n$-1\r\n' * 2048)
                elif mode == 'array':
                    receive(peer, frame(b'EXEC'))
                    peer.sendall(b'*3\r\n*2\r\n:-9223372036854775808\r\n:+9223372036854775807\r\n*-1\r\n*0\r\n')
                elif mode == 'backpressure':
                    # Leave most of the payload queued. The writer must stop
                    # at its deadline before an entire command reaches us.
                    receive(peer, b'*2\r\n$4\r\nECHO\r\n$4194304\r\n')
                    assert app.wait(timeout=3) == 0
                    with peer.makefile('rb') as stream:
                        data = stream.read()
                    assert 0 < len(data) < 4194304
                    return
                else:
                    receive(peer, frame(b'PING'))
                    peer.sendall(response)
                    if mode == 'closed':
                        peer.shutdown(socket.SHUT_WR)
                    if mode == 'timeout':
                        # A trickle of bytes must not reset the batch deadline.
                        for _ in range(20):
                            time.sleep(.015)
                            try:
                                peer.sendall(b'a')
                            except (BrokenPipeError, ConnectionResetError):
                                break
                        else:
                            raise AssertionError('deadline ignored')
                try:
                    assert peer.recv(1) == b''
                except ConnectionResetError:
                    # A trickle byte can arrive between deadline expiry and
                    # close. Linux may signal unread bytes with ECONNRESET.
                    if mode != 'timeout':
                        raise
            assert app.wait(timeout=5) == 0, (mode, response[:60])


def live(runner, directory, server, bench):
    path = directory / 'live.sock'
    path.unlink(missing_ok=True)
    # Port zero disables TCP. Never connect to a developer's existing database.
    with subprocess.Popen([server, '--port', '0', '--unixsocket', path, '--unixsocketperm', '700',
                           '--save', '', '--appendonly', 'no', '--loglevel', 'warning'],
                          cwd=directory) as process:
        try:
            for _ in range(100):
                if path.exists():
                    break
                assert process.poll() is None
                time.sleep(.02)
            assert path.exists()
            subprocess.run([*runner, 'real', path], check=True, timeout=15)
            if bench:
                output = subprocess.check_output([*runner, 'bench', path], text=True, timeout=30 + bench)
                for name, width in (('PING', 1), ('PING', 128), ('EXISTS', 128)):
                    runs = [tuple(map(int, line.split()[1:])) for line in output.splitlines()
                            if line.startswith(f'{name} {width} ')][1:]
                    assert len(runs) == bench
                    print(f"{bench*4096} verified {name} width {width} in {sum(r[1] for r in runs)/1e9:.3f}s")
                    ns = median(run[1] for run in runs)
                    allocations = median(run[2] for run in runs)
                    print(f'{width} commands/batch, {4096e9/ns:,.0f} {name}/s, '
                          f'{allocations/4096:.2f} client allocations/command')
        finally:
            process.terminate()
            process.wait(timeout=5)


def suite(runner, directory, server, bench):
    subprocess.run([*runner, 'invalid', directory / 'missing'], check=True, timeout=5)
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1', 0))
        subprocess.run([*runner, 'refused', str(reserved.getsockname()[1])], check=True, timeout=5)
    for mode in ('tcp', 'batch', 'array', 'backpressure', 'duplex', 'dense'):
        fixture(runner, directory, mode)
    fixture(runner, directory, 'limits', b'+PONG\r\n')
    fixture(runner, directory, 'timeout', b'+')
    fixture(runner, directory, 'closed', b'$4\r\nabc')
    for invalid in (b'+ok\n', b'+ok\rx', b'$2\r\naaxx', b'$-2\r\n', b'$+2\r\n', b'*\r\n',
                    b':9223372036854775808\r\n', b':-9223372036854775809\r\n', b':1z\r\n',
                    b':\r\n', b':-\r\n', b':+\r\n', b':+-1\r\n', b': 1\r\n',
                    b'*-0\r\n', b'$-01\r\n', b'*+1\r\n', b'$1\x00\r\n',
                    b'%', b'*2\r\n+ok\r\n#', b'+ok\r\n+extra\r\n', b'$18446744073709551616\r\n'):
        fixture(runner, directory, 'protocol', invalid)
    for over in (b'*65536\r\n', b'*2\r\n*65534\r\n', b'$8388608\r\n', b'$18446744073709551615\r\n',
                 b'*1\r\n' * 33, b'+' + b'a' * 4097):
        fixture(runner, directory, 'limit', over)
    if server:
        live(runner, directory, server, bench)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    parser.add_argument('--server', type=Path, default=shutil.which('redis-server') or shutil.which('valkey-server'))
    parser.add_argument('--aarch64', action='store_true')
    parser.add_argument('--bench', action='store_true', help='measure release-mode PING and EXISTS throughput')
    parser.add_argument('--bench-rounds', type=int, default=5, help='timed batches after one warmup')
    opts = parser.parse_args()
    if not 1 <= opts.bench_rounds <= 100000:
        parser.error('--bench-rounds must be in 1..100000')
    # Multicall distributions select server mode from the symlink name.
    server = opts.server.absolute() if opts.server else None
    if opts.bench and not server:
        parser.error('--bench requires a Redis or Valkey server binary')
    with tempfile.TemporaryDirectory(prefix='sweat-redis-') as tmp:
        directory = Path(tmp)
        app = directory / 'check'
        (app / 'src').mkdir(parents=True)
        (app / 'src/main.swt').write_text(PROGRAM.replace('BENCH_ROUNDS', str(opts.bench_rounds + 1)))
        (app / 'sweat.json').write_text(json.dumps({
            'name': 'check_redis', 'dependencies': {'redis': {'path': str(ROOT / 'packages/redis')}},
            'lints': {'unsafe': 'forbid', 'unused_must_use': 'deny'}}))
        exe = directory / 'run'
        flags = [([], ['--no-opt', '--features', 'leak-check']), ([], ['--release'])]
        if opts.aarch64:
            qemu = shutil.which('qemu-aarch64-static') or shutil.which('qemu-aarch64')
            if not qemu:
                parser.error('--aarch64 requires qemu-aarch64-static or qemu-aarch64')
            flags.append(([qemu], ['--release', '--target', 'aarch64-linux']))
        for runner, extras in flags:
            subprocess.run([opts.compiler.resolve(), 'build', app, '--no-cache', '--human', '-o', exe, *extras],
                           check=True, timeout=45)
            ok, reason = assert_zero_libc_pie(exe)
            assert ok, reason
            suite([*runner, exe], directory, server, opts.bench_rounds if opts.bench and extras == ['--release'] else 0)
            print('Redis checks passed', *extras)
    print('Live server:', server or 'skipped, install Redis or Valkey to include live tests')


if __name__ == '__main__':
    main()
