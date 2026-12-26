"""Verify pooled RESP2 batches, isolated session state and checked MULTI / EXEC replies."""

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
from test_redis import duplex, frame, receive

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''module redis_pool_check.main
use redis (Batch, Client, Command, RedisError, Reply)
use redis.pool (Pool, PoolHandle, PoolStats)
use std.fs (read_dir)
use std.os (getuid)
use std.env (args)
use std.io (println)
use std.rt (heap_live_count, heap_alloc_count, to_u32)
use std.thread (Thread)
use std.time (monotonic_ns, sleep_ms)

fn fds() io -> USize {
  let entries = read_dir("/proc/self/fd") else panic("fd count")
  entries.len()
}

fn expect[T](result: Result[T, RedisError], error: RedisError) io {
  match result {
    .ok(_) { panic("expected failure") }
    .err(e) { assert e == error }
  }
}

fn text(reply: Reply) -> String {
  match reply {
    .simple(value) { value }
    .bulk(value) { value }
    _ { panic("text reply") }
  }
}

fn integer(reply: Reply) -> Int {
  match reply {
    .integer(value) { value }
    _ { panic("integer reply") }
  }
}

fn batch(command: Command) io -> Batch {
  var commands: List[Command] = List.empty()
  commands.push(command)
  Batch.compile(commands) else panic("compile command")
}

fn pair(a: Command, b: Command) io -> Batch {
  var commands: List[Command] = List.empty()
  commands.push(a)
  commands.push(b)
  Batch.compile(commands) else panic("compile pair")
}

fn refuse(name: String) io {
  var commands: List[Command] = List.empty()
  commands.push(Command.new("PING"))
  commands.push(Command.new(name))
  expect(Batch.compile(commands), RedisError.invalid)
}

fn isolated() io {
  refuse("aUTh")
  refuse("SELECT")
  refuse("RESET")
  refuse("MULTI")
  refuse("EXEC")
  refuse("WATCH")
  refuse("client")
  refuse("HELLO")
  refuse("subscribe")
  refuse("READONLY")
  refuse("config")
  refuse("EVAL")
  refuse("custom.command")
  refuse("PING\0")
  refuse("PING\r\n")
  var cmds: List[Command] = List.empty()
  expect(Batch.compile(cmds), RedisError.invalid)
  for _ in 0..4097 { cmds.push(Command.new("PING")) }
  expect(Batch.compile(cmds), RedisError.limit)
  expect(Pool.unix("/x", 1000u64, 0usize), RedisError.invalid)
  expect(Pool.local(6379u32, 1000u64, 65usize), RedisError.invalid)
  expect(Pool.unix_auth("/x", getuid(), "default", b"", 1000u64, 1usize), RedisError.invalid)
  expect(Client.unix_auth("/x", getuid(), "", b"fixture", 1000u64), RedisError.invalid)
  expect(Client.unix_auth("/x", getuid(), "default", b"", 1000u64), RedisError.invalid)
  var long = "a"
  for _ in 0..9 { long = long + long }
  expect(Pool.unix_auth("/x", getuid(), long, b"fixture", 1000u64, 1usize), RedisError.invalid)
  expect(Client.unix_auth("/x", getuid(), long, b"fixture", 1000u64), RedisError.invalid)
}

fn ping(handle: PoolHandle) io {
  let request = batch(Command.new("PING"))
  let rows = handle.run(request, 100u64) else panic("ping")
  assert rows.len() == 1usize && text(rows[0usize]) == "PONG"
}

fn stress(handle: PoolHandle) io {
  let updates = pair(Command.new("INCR").arg("count"), Command.new("GET").arg("count"))
  var threads: List[Thread] = List.empty()
  for n in 0..8 {
    let thread = Thread.start_io(fn() -> Int {
      let value = "worker {n}\r\n\0"
      let echo = batch(Command.new("ECHO").arg(value))
      for _ in 0..16 {
        let result = handle.run(echo, 3000u64) else panic("worker echo")
        assert text(result[0usize]) == value
        let rows = handle.transaction(updates, 3000u64) else panic("worker transaction")
        assert rows.len() == 2usize
        assert String.from_int(integer(rows[0usize])) == text(rows[1usize])
        let stats: PoolStats = handle.stats()
        assert stats.idle + stats.leased == 2usize
      }
      16
    })
    threads.push(thread)
  }
  for worker in threads { assert worker.join() == 16 }
  assert handle.stats().idle == 2usize && handle.stats().waiting == 0usize
  let result = handle.run(batch(Command.new("GET").arg("count")), 100u64) else panic("count")
  assert text(result[0usize]) == "128"
}

fn real(path: String) io {
  var pool = Pool.unix(path, 3000u64, 2usize) else panic("pool startup")
  let handle = pool.handle()
  var first = handle.acquire(0u64) else panic("first")
  var second = handle.acquire(0u64) else panic("second")
  expect(handle.acquire(0u64), RedisError.timeout)
  expect(handle.acquire(2u64), RedisError.timeout)
  expect(handle.acquire(3600001u64), RedisError.invalid)
  let ping_cmd = batch(Command.new("PING"))
  first.release()
  first.release()
  expect(first.run(ping_cmd), RedisError.closed)
  second.discard()
  assert handle.stats().idle == 1usize && handle.stats().leased == 0usize
  expect(pool.replenish(b"password"), RedisError.invalid)
  let n = pool.replenish(b"") else panic("refill")
  assert n == 1usize
  let value = "one\r\n*1\r\n$4\r\nPING\r\n\0" + String.from_byte(255u8)
  let request = pair(Command.new("SET").arg("key").arg(value), Command.new("GET").arg("key"))
  assert request.len() == 2usize
  let data = handle.run(request, 0u64) else panic("binary batch")
  assert text(data[0usize]) == "OK" && text(data[1usize]) == value
  let atomic = handle.transaction(request, 0u64) else panic("binary transaction")
  assert text(atomic[1usize]) == value
  let wrong = pair(Command.new("SET").arg("key").arg("str"), Command.new("INCR").arg("key"))
  expect(handle.run(wrong, 0u64), RedisError.command(1usize))
  expect(handle.transaction(wrong, 0u64), RedisError.command(1usize))
  let invalid = pair(Command.new("SET").arg("key").arg("should-not-run"), Command.new("GET"))
  expect(handle.transaction(invalid, 0u64), RedisError.queue(1usize))
  let key = handle.run(batch(Command.new("GET").arg("key")), 0u64) else panic("queue error")
  assert text(key[0usize]) == "str"
  var big: List[Command] = List.empty()
  for _ in 0..4096 { big.push(Command.new("PING")) }
  let full = Batch.compile(big) else panic("4096 commands")
  expect(handle.transaction(full, 0u64), RedisError.limit)
  let pongs = handle.run(full, 0u64) else panic("full batch after transaction limit")
  assert pongs.len() == 4096usize
  assert handle.stats().idle == 2usize
  stress(handle)
  var left = handle.acquire(0u64) else panic("left")
  var right = handle.acquire(0u64) else panic("right")
  let waiter = Thread.start_io(fn() -> Int {
    expect(handle.acquire(5000u64), RedisError.closed)
    1
  })
  let deadline = monotonic_ns() + 3000000000u64
  while handle.stats().waiting == 0usize {
    assert monotonic_ns() < deadline
    sleep_ms(1u64)
  }
  pool.close()
  pool.close()
  assert waiter.join() == 1
  assert handle.stats().closed
  let after = left.run(ping_cmd) else panic("lease after close")
  assert text(after[0usize]) == "PONG"
  left.release()
  right.release()
  expect(handle.acquire(0u64), RedisError.closed)
  assert handle.stats().leased == 0usize && handle.stats().idle == 0usize
}

fn auth(path: String) io {
  let uid = getuid()
  expect(Client.unix_auth(path, uid, "default", b"wrong", 2000u64), RedisError.authentication)
  var db = Client.unix_auth(path, uid, "default", b"fixture-only", 2000u64) else panic("direct auth")
  let pong = db.execute(Command.new("PING")) else panic("direct authenticated ping")
  assert text(pong) == "PONG"
  db.close()
  expect(Pool.unix(path, 2000u64, 1usize), RedisError.authentication)
  expect(Pool.unix_auth(path, uid, "default", b"wrong", 2000u64, 1usize), RedisError.authentication)
  var pool = Pool.unix_auth(path, uid, "default", b"fixture-only", 2000u64, 1usize) else panic("auth")
  var long = "a"
  for _ in 0..13 { long = long + long }
  expect(pool.replenish(long.as_bytes()), RedisError.invalid)
  let handle = pool.handle()
  ping(handle)
  var lease = handle.acquire(0u64) else panic("discard")
  lease.discard()
  expect(handle.acquire(0u64), RedisError.closed)
  expect(pool.replenish(b""), RedisError.invalid)
  expect(pool.replenish(b"wrong"), RedisError.authentication)
  let added = pool.replenish(b"fixture-only") else panic("authenticated refill")
  assert added == 1usize
  ping(handle)
}

fn bench(path: String) io {
  let pool = Pool.unix(path, 3000u64, 1usize) else panic("benchmark pool")
  let handle = pool.handle()
  var direct = Client.unix(path, 3000u64) else panic("direct")
  for _sample in 0..6 {
    var width = 1usize
    while width <= 128usize {
      var commands: List[Command] = List.empty()
      for _ in 0usize..width { commands.push(Command.new("PING")) }
      let ready = Batch.compile(commands) else panic("preparation")
      for mode in 0..2 {
        let allocations = heap_alloc_count()
        let start = monotonic_ns()
        for _ in 0usize..(4096usize / width) {
          let replies = if mode == 0 {
            direct.pipeline(commands) else panic("direct pipeline")
          } else {
            handle.run(ready, 100u64) else panic("prepared pipeline")
          }
          assert replies.len() == width
          for i in 0usize..width { assert text(replies[i]) == "PONG" }
        }
        let elapsed = monotonic_ns() - start
        let allocated = heap_alloc_count() - allocations
        println("{width} {mode} {elapsed} {allocated}")
      }
      width *= 128usize
    }
  }
}

fn check() io {
  let argv = args()
  let mode = argv[1usize]
  let path = argv[2usize]
  if mode == "invalid" { isolated(); return }
  if mode == "real" { real(path); return }
  if mode == "auth" { auth(path); return }
  if mode == "bench" { bench(path); return }
  if mode == "tcp" {
    let port = path.parse_int() else panic("port")
    let pool = Pool.local(to_u32(port), 2000u64, 1usize) else panic("tcp")
    ping(pool.handle())
    return
  }
  if mode == "peer" {
    expect(Pool.unix_auth(path, getuid() + 1u32, "default", b"fixture", 2000u64, 1usize), RedisError.peer)
    return
  }
  if mode == "direct-peer" {
    expect(Client.unix_auth(path, getuid() + 1u32, "default", b"fixture", 2000u64), RedisError.peer)
    return
  }
  if mode == "direct-auth" {
    var db = Client.unix_auth(path, getuid(), "reporter", b"fixture\0\r\n", 2000u64) else panic("auth")
    let pong = db.execute(Command.new("PING")) else panic("ping")
    assert text(pong) == "PONG"
    return
  }
  if mode == "partial" {
    expect(Pool.unix(path, 2000u64, 2usize), RedisError.authentication)
    return
  }
  let pool = Pool.unix(path, 2000u64, 1usize) else panic("fixture startup")
  let handle = pool.handle()
  if mode == "duplex" {
    var payload = "w"
    for _ in 0..21 { payload = payload + payload }
    let request = pair(Command.new("GET").arg("a"), Command.new("SET").arg("b").arg(payload))
    let data = handle.run(request, 0u64) else panic("duplex")
    var expected = "r"
    for _ in 0..20 { expected = expected + expected }
    assert text(data[0usize]) == expected && text(data[1usize]) == "OK"
    ping(handle)
    return
  }
  let commands = pair(Command.new("INCR").arg("k"), Command.new("GET").arg("k"))
  if mode == "batch" {
    let replies = handle.run(commands, 0u64) else panic("batch")
    assert integer(replies[0usize]) == 1
    assert text(replies[1usize]) == "1"
    ping(handle)
    return
  }
  if mode == "denied" || mode == "exec" {
    expect(handle.transaction(commands, 0u64), RedisError.transaction)
  } else if mode == "queued" {
    expect(handle.run(commands, 0u64), RedisError.protocol)
  } else if mode == "limit" {
    expect(handle.run(commands, 0u64), RedisError.limit)
  } else if mode == "txlimit" {
    expect(handle.transaction(commands, 0u64), RedisError.limit)
  } else if mode == "nested" {
    expect(handle.run(commands, 0u64), RedisError.command(1usize))
    ping(handle)
    return
  } else {
    expect(handle.transaction(commands, 0u64), RedisError.protocol)
  }
  assert handle.stats().idle == 0usize && handle.stats().leased == 0usize
  expect(handle.acquire(0u64), RedisError.closed)
}

fn main() io {
  let before = fds()
  check()
  assert before == fds()
  assert heap_live_count() == 0
}
'''


def fixture(runner, directory, mode, reply=b''):
    family = socket.AF_INET if mode == 'tcp' else socket.AF_UNIX
    with socket.socket(family) as listener:
        if mode == 'tcp':
            listener.bind(('127.0.0.1', 0))
            endpoint = str(listener.getsockname()[1])
        else:
            endpoint = str(directory / 'mock.sock')
            Path(endpoint).unlink(missing_ok=True)
            listener.bind(endpoint)
        listener.listen(2)
        listener.settimeout(4)
        with subprocess.Popen([*runner, mode, endpoint]) as client:
            with listener.accept()[0] as peer:
                peer.settimeout(4)
                if mode == 'direct-auth':
                    receive(peer, frame(b'AUTH', b'reporter', b'fixture\0\r\n'))
                    peer.sendall(b'+OK\r\n')
                if mode not in ('peer', 'direct-peer'):
                    receive(peer, frame(b'PING'))
                    peer.sendall(b'+PONG\r\n')
                if mode == 'partial':
                    with listener.accept()[0] as second:
                        second.settimeout(4)
                        receive(second, frame(b'PING'))
                        second.sendall(b'-NOAUTH required\r\n')
                        assert second.recv(1) == b''
                elif mode == 'duplex':
                    duplex(peer)
                elif mode not in ('peer', 'direct-peer', 'direct-auth', 'tcp'):
                    request = frame(b'INCR', b'k') + frame(b'GET', b'k')
                    if mode in ('batch', 'queued', 'limit', 'nested'):
                        receive(peer, request)
                        peer.sendall(reply)
                    else:
                        receive(peer, frame(b'MULTI'))
                        if mode == 'denied':
                            peer.sendall(b'-NOPERM no MULTI\r\n')
                        else:
                            peer.sendall(b'+OK\r\n')
                            receive(peer, request + frame(b'EXEC'))
                            peer.sendall(reply)
                if mode in ('batch', 'tcp', 'nested'):
                    receive(peer, frame(b'PING'))
                    peer.sendall(b'+PONG\r\n')
                # Especially important after an ACL rejection of MULTI.
                assert peer.recv(1) == b'', mode
            assert client.wait(timeout=5) == 0, mode


def live(runner, directory, server, bench):
    path = directory / 'live.sock'
    config = directory / 'test.conf'
    for mode in ('real', 'auth'):
        path.unlink(missing_ok=True)
        config.write_text('requirepass fixture-only\n' if mode == 'auth' else '')
        with subprocess.Popen([server, config, '--port', '0', '--unixsocket', path,
                               '--unixsocketperm', '700', '--save', '', '--appendonly', 'no',
                               '--loglevel', 'warning'], cwd=directory, stdout=subprocess.DEVNULL) as process:
            try:
                for _ in range(100):
                    if path.exists():
                        break
                    assert process.poll() is None
                    time.sleep(.02)
                assert path.exists()
                subprocess.run([*runner, mode, path], check=True, timeout=20)
                if mode == 'real' and bench:
                    out = subprocess.check_output([*runner, 'bench', path], text=True, timeout=25)
                    samples = [tuple(map(int, row.split())) for row in out.splitlines()]
                    for width in (1, 128):
                        for policy, label in enumerate(('direct', 'pooled prepared')):
                            runs = [row for row in samples if row[:2] == (width, policy)][1:]
                            assert len(runs) == 5
                            elapsed = median(row[2] for row in runs)
                            allocations = median(row[3] for row in runs)
                            print(f'{width} {label}, {4096e9/elapsed:,.0f} PING/s, '
                                  f'{allocations/4096:.2f} allocations/command')
            finally:
                process.terminate()
                process.wait(timeout=5)


def suite(runner, directory, server, bench):
    subprocess.run([*runner, 'invalid', directory / 'missing'], check=True, timeout=5)
    for mode in ('tcp', 'peer', 'direct-peer', 'direct-auth', 'partial', 'denied', 'duplex'):
        fixture(runner, directory, mode)
    fixture(runner, directory, 'batch', b':1\r\n$1\r\n1\r\n')
    fixture(runner, directory, 'queued', b'+QUEUED\r\n+QUEUED\r\n')
    fixture(runner, directory, 'queued', b'-ERR first\r\n+QUEUED\r\n')
    fixture(runner, directory, 'nested', b':1\r\n*1\r\n-ERR failed\r\n')
    fixture(runner, directory, 'limit', b'$8388608\r\n')
    # MULTI adds one node and five wire bytes to the EXEC phase.
    tx = b'+QUEUED\r\n+QUEUED\r\n*2\r\n:1\r\n'
    fixture(runner, directory, 'txlimit', tx + b'*65531\r\n')
    n = (1 << 23) - len(tx) - len(b'$0000000\r\n\r\n')
    fixture(runner, directory, 'txlimit', tx + b'$%d\r\n' % n)
    fixture(runner, directory, 'exec', b'+QUEUED\r\n+QUEUED\r\n-NOPERM no EXEC\r\n')
    for invalid in (b'+QUEUED\r\n+QUEUED\r\n*1\r\n:1\r\n',
                    b'+OK\r\n+QUEUED\r\n*2\r\n:1\r\n:1\r\n',
                    b'+QUEUED\r\n+QUEUED\r\n*-1\r\n'):
        fixture(runner, directory, 'protocol', invalid)
    if server:
        live(runner, directory, server, bench)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    parser.add_argument('--server', type=Path, default=shutil.which('redis-server') or shutil.which('valkey-server'))
    parser.add_argument('--aarch64', action='store_true')
    parser.add_argument('--bench', action='store_true', help='measure release-mode PING throughput')
    opts = parser.parse_args()
    # Multicall distributions select server mode from the symlink name.
    server = opts.server.absolute() if opts.server else None
    if opts.bench and not server:
        parser.error('--bench requires a Redis or Valkey server binary')
    with tempfile.TemporaryDirectory(prefix='sweat-redis-pool-') as tmp:
        directory = Path(tmp)
        app = directory / 'check'
        (app / 'src').mkdir(parents=True)
        (app / 'src/main.swt').write_text(PROGRAM)
        (app / 'sweat.json').write_text(json.dumps({
            'name': 'redis_pool_check', 'dependencies': {'redis': {'path': str(ROOT / 'packages/redis')}},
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
            suite([*runner, exe], directory, server, opts.bench and extras == ['--release'])
            print('Redis pool checks passed', *extras)
    print('Live server:', server or 'skipped, install Redis or Valkey to include live tests')


if __name__ == '__main__':
    main()
