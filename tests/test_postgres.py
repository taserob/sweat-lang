"""Exercise native SCRAM, extended queries and bounded PostgreSQL responses."""

import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import tempfile
import time

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''module check_postgres.main
use postgres (Client, Query, PgError, Transaction, Results)
use std.env (args)
use std.os (getuid)
use std.rt (heap_live_count, to_int)
use std.fs (read_dir)
use std.thread (Thread)
use postgres.pool (Pool, PoolHandle, PoolStats, Lease)
use postgres.migrations (Migration, migrate)
use std.io (println)
use std.time (monotonic_ns, sleep_ms)

fn expect[T](result: Result[T, PgError], error: PgError) io {
  match result {
    .ok(_) { panic("expected error") }
    .err(e) { assert e == error }
  }
}

fn sql(inout db: Client, statement: String) io -> Results {
  let query = Query.new(statement)
  db.query(query) else panic("SQL failed")
}

fn first(ref data: Results) -> String {
  assert data.rows.len() > 0usize
  data.rows[0usize].values[0usize] else panic("expected first value")
}

fn real(inout db: Client) io {
  let tricky = "O'Reilly; SELECT 99; -- \r\n 東京"
  var q = Query.new("SELECT $1::text AS label, $2::int + 7 AS total, $3::text, $4::text")
  q.bind(tricky)
  q.bind("35")
  q.bind_null()
  q.bind("")
  let data = db.query(q) else panic("bind")
  assert data.command == "SELECT 1"
  assert data.columns.len() == 4usize
  assert data.columns[0usize].name == "label"
  assert data.columns[0usize].oid == 25u32
  assert data.columns[1usize].name == "total"
  assert data.columns[1usize].oid == 23u32
  assert data.column_index("total").unwrap_or(9usize) == 1usize
  assert data.column_index("absent").is_none()
  assert data.column_index("text").is_none()
  let ambiguous = sql(inout db, "SELECT 1 AS name, 2 AS name")
  assert ambiguous.column_index("name").is_none()
  assert first(data) == tricky
  let row = data.rows[0usize]
  let sum = row.values[1usize] else panic("sum")
  assert sum == "42"
  assert row.values[2usize].is_none()
  let empty = row.values[3usize] else panic("empty")
  assert empty.is_empty()

  let zero = sql(inout db, "SELECT 1 WHERE false")
  assert zero.rows.len() == 0usize && zero.columns.len() == 1usize
  assert sql(inout db, "BEGIN").command == "BEGIN"
  assert db.transaction() == Transaction.active
  let bad = Query.new("SELECT 1 / 0")
  expect(db.query(bad), PgError.database("22012"))
  assert db.is_open() && db.transaction() == Transaction.failed
  assert sql(inout db, "ROLLBACK").command == "ROLLBACK"
  assert db.transaction() == Transaction.idle

  let two = Query.new("SELECT 1; SELECT 2")
  expect(db.query(two), PgError.database("42601"))
  let bad_sql = Query.new("SELECT 1\0")
  expect(db.query(bad_sql), PgError.invalid)
  var bad_value = Query.new("SELECT $1::text")
  bad_value.bind("a\0b")
  expect(db.query(bad_value), PgError.invalid)
  let invalid_byte = String.from_byte(255u8)
  expect(db.query(Query.new("SELECT '" + invalid_byte + "'")), PgError.invalid)
  var invalid_value = Query.new("SELECT $1::text")
  invalid_value.bind(invalid_byte)
  expect(db.query(invalid_value), PgError.invalid)
  var many = Query.new("SELECT 1")
  for _i in 0..4097 { many.bind_null() }
  expect(db.query(many), PgError.limit)
  assert db.is_open()
  let large = sql(inout db, "SELECT repeat('a', 200000)")
  assert first(large).len() == 200000usize
  db.trim()
  let table = sql(inout db, "SELECT generate_series(1,2000)")
  assert table.rows.len() == 2000usize
  let last = table.rows[1999usize].values[0usize] else panic("last row")
  assert last == "2000"
  assert first(data) == tricky
  let overflow = Query.new("SELECT generate_series(1,65537)")
  expect(db.query(overflow), PgError.limit)
  assert !db.is_open()
}

fn fd_count() io -> USize {
  let entries = read_dir("/proc/self/fd") else panic("fd count")
  entries.len()
}

fn lease_sql(inout lease: Lease, statement: String) io -> Results {
  let q = Query.new(statement)
  lease.query(q) else panic("lease query")
}

fn change_session(handle: PoolHandle) io -> String {
  var db = handle.acquire(1000u64) else panic("checkout")
  let pid = first(lease_sql(inout db, "SELECT pg_backend_pid()"))
  let _ = lease_sql(inout db, "SET application_name='previous-tenant'")
  let _ = lease_sql(inout db, "CREATE TEMP TABLE private_data(value int)")
  let _ = lease_sql(inout db, "BEGIN")
  let bad = Query.new("SELECT 1/0")
  expect(db.query(bad), PgError.database("22012"))
  assert db.transaction() == Transaction.failed
  pid
}

fn contention(handle: PoolHandle) io {
  var workers: List[Thread] = List.empty()
  for n in 0..8 {
    let thread = Thread.start_io(fn() -> Int {
      for i in 0..12 {
        var db = handle.acquire(2000u64) else panic("concurrent checkout")
        let value = "worker {n} row {i}"
        var q = Query.new("SELECT $1::text")
        q.bind(value)
        let rows = db.query(q) else panic("concurrent query")
        assert first(rows) == value
        let snapshot: PoolStats = handle.stats()
        assert snapshot.leased > 0usize && snapshot.leased + snapshot.idle == 2usize
        db.release() else panic("concurrent release")
      }
      12
    })
    workers.push(thread)
  }
  for worker in workers { assert worker.join() == 12 }
  assert handle.stats().idle == 2usize
  assert handle.stats().waiting == 0usize
}

fn check_pool(path: String, ref password: Bytes) io {
  let uid = getuid()
  expect(Pool.unix(path, uid, "sweat", "postgres", password, 5000u64, 0usize), PgError.invalid)
  expect(Pool.unix(path, uid, "sweat", "postgres", password, 5000u64, 65usize), PgError.invalid)
  var pool = Pool.unix(path, uid, "sweat", "postgres", password, 5000u64, 2usize) else panic("pool")
  let handle = pool.handle()
  let previous = change_session(handle)
  assert handle.stats().idle == 2usize
  var first_lease = handle.acquire(0u64) else panic("first")
  let pid = first(lease_sql(inout first_lease, "SELECT pg_backend_pid()"))
  assert pid == previous
  assert first(lease_sql(inout first_lease, "SHOW application_name")) != "previous-tenant"
  assert first(lease_sql(inout first_lease, "SELECT to_regclass('private_data') IS NULL")) == "t"
  assert first_lease.transaction() == Transaction.idle
  var second = handle.acquire(0u64) else panic("second")
  assert first(lease_sql(inout second, "SELECT pg_backend_pid()")) != pid
  expect(handle.acquire(0u64), PgError.timeout)
  expect(handle.acquire(2u64), PgError.timeout)
  assert handle.stats().waiting == 0usize
  first_lease.release() else panic("release")
  first_lease.release() else panic("double release")
  let q = Query.new("SELECT 1")
  expect(first_lease.query(q), PgError.closed)
  second.discard()
  assert handle.stats().idle == 1usize && handle.stats().leased == 0usize
  let n = pool.replenish(password) else panic("refill")
  assert n == 1usize
  contention(handle)

  var left = handle.acquire(0u64) else panic("left")
  var right = handle.acquire(0u64) else panic("right")
  let blocked = Thread.start_io(fn() -> Int {
    expect(handle.acquire(5000u64), PgError.closed)
    1
  })
  let deadline = monotonic_ns() + 3000000000u64
  while handle.stats().waiting == 0usize { assert monotonic_ns() < deadline }
  pool.close()
  assert blocked.join() == 1
  assert handle.stats().closed
  assert first(lease_sql(inout left, "SELECT 1")) == "1"
  left.release() else panic("closed pool release")
  right.discard()
  assert handle.stats().leased == 0usize && handle.stats().waiting == 0usize
  expect(handle.acquire(100u64), PgError.closed)
  expect(pool.replenish(password), PgError.closed)
}

fn plan() -> List[Migration] {
  var steps: List[Migration] = List.empty()
  var create = Migration.new(1, "create", "CREATE TABLE public.ledger (id int PRIMARY KEY)")
  create.add("INSERT INTO public.ledger VALUES (1)")
  steps.push(create)
  steps.push(Migration.new(2, "second", "INSERT INTO public.ledger VALUES (2)"))
  steps
}

fn run_plan(path: String) io -> Int {
  var db = Client.unix(path, getuid(), "sweat", "postgres", b"fixture-only-password", 5000u64) else panic("concurrent connect")
  let changes = plan()
  let count = migrate(inout db, changes) else panic("concurrent migration")
  to_int(count)
}

fn check_migrations(path: String, ref password: Bytes) io {
  var db = Client.unix(path, getuid(), "sweat", "postgres", password, 5000u64) else panic("migration connect")
  let changes = plan()
  let _ = sql(inout db, "BEGIN")
  expect(migrate(inout db, changes), PgError.transaction)
  assert db.transaction() == Transaction.active
  let _ = sql(inout db, "ROLLBACK")
  var invalid: List[Migration] = List.empty()
  invalid.push(Migration.new(1, "bad", " COMMIT"))
  expect(migrate(inout db, invalid), PgError.invalid)
  invalid[0usize] = Migration.new(2, "gap", "CREATE TABLE public.oops(id int)")
  expect(migrate(inout db, invalid), PgError.invalid)
  let _ = sql(inout db, "CREATE SCHEMA sweat_migrations")
  let _ = sql(inout db, "GRANT CREATE ON SCHEMA sweat_migrations TO PUBLIC")
  expect(migrate(inout db, changes), PgError.owner)
  assert db.transaction() == Transaction.idle
  let _ = sql(inout db, "DROP SCHEMA sweat_migrations")
  // Hold the exact lock and inspect PostgreSQL's live waiters. Require
  // both concurrent runners to reach the lock before letting either run.
  let _ = sql(inout db, "BEGIN")
  let _ = sql(inout db, "SELECT pg_catalog.pg_advisory_xact_lock(1701602657, 1937204580)")
  let a = Thread.start_io(fn() -> Int { run_plan(path) })
  let b = Thread.start_io(fn() -> Int { run_plan(path) })
  let deadline = monotonic_ns() + 4000000000u64
  loop {
    let waiting = sql(inout db, "SELECT count(*) FROM pg_catalog.pg_locks WHERE locktype='advisory' AND classid=1701602657 AND objid=1937204580 AND NOT granted")
    if first(waiting) == "2" { break }
    assert monotonic_ns() < deadline
    sleep_ms(2u64)
  }
  assert first(sql(inout db, "SELECT to_regnamespace('sweat_migrations') IS NULL")) == "t"
  let _ = sql(inout db, "ROLLBACK")
  let first_count = a.join()
  let second_count = b.join()
  assert first_count + second_count == 2
  assert first_count == 2 || second_count == 2
  let rerun = migrate(inout db, changes) else panic("rerun")
  assert rerun == 0usize
  // Column grants live in pg_attribute even without a table-level ACL.
  let _ = sql(inout db, "GRANT SELECT (digest) ON sweat_migrations.history TO PUBLIC")
  let readable = migrate(inout db, changes) else panic("read-only column grant")
  assert readable == 0usize
  let _ = sql(inout db, "GRANT UPDATE (digest) ON sweat_migrations.history TO PUBLIC")
  expect(migrate(inout db, changes), PgError.owner)
  assert db.transaction() == Transaction.idle
  let _ = sql(inout db, "REVOKE UPDATE (digest) ON sweat_migrations.history FROM PUBLIC")
  let _ = sql(inout db, "GRANT INSERT (version, name, digest) ON sweat_migrations.history TO PUBLIC")
  expect(migrate(inout db, changes), PgError.owner)
  assert db.transaction() == Transaction.idle
  let _ = sql(inout db, "REVOKE INSERT (version, name, digest) ON sweat_migrations.history FROM PUBLIC")
  var drifted = plan()
  drifted[1usize] = Migration.new(2, "second", "INSERT INTO public.ledger VALUES (3)")
  expect(migrate(inout db, drifted), PgError.history(2))
  let empty: List[Migration] = List.empty()
  expect(migrate(inout db, empty), PgError.history(1))
  var more = plan()
  more.push(Migration.new(3, "third", "INSERT INTO public.ledger VALUES (3)"))
  more.push(Migration.new(4, "duplicate", "INSERT INTO public.ledger VALUES (1)"))
  expect(migrate(inout db, more), PgError.database("23505"))
  assert db.transaction() == Transaction.idle
  assert first(sql(inout db, "SELECT count(*) FROM public.ledger")) == "2"
  assert first(sql(inout db, "SELECT count(*) FROM sweat_migrations.history")) == "2"
  more[3usize] = Migration.new(4, "another", "INSERT INTO public.ledger VALUES (4)")
  let added = migrate(inout db, more) else panic("after rollback")
  assert added == 2usize
  assert first(sql(inout db, "SELECT count(*) FROM public.ledger")) == "4"
}

fn check() io {
  let argv = args()
  let mode = argv[1usize]
  let path = argv[2usize]
  let uid = getuid()
  let secret = b"fixture-only-password"
  if mode == "partial" {
    let initial = fd_count()
    expect(Pool.unix(path, uid, "sweat", "postgres", secret, 5000u64, 2usize), PgError.authentication)
    assert fd_count() == initial
    return
  }
  if mode == "reset" || mode == "dirty" {
    let initial = fd_count()
    let pool = Pool.unix(path, uid, "sweat", "postgres", secret, 5000u64, 1usize) else panic("fixture pool")
    let handle = pool.handle()
    var lease = handle.acquire(0u64) else panic("fixture checkout")
    if mode == "reset" {
      expect(lease.release(), PgError.database("XX000"))
    } else {
      expect(lease.release(), PgError.protocol)
    }
    assert handle.stats().idle == 0usize && handle.stats().leased == 0usize
    expect(handle.acquire(100u64), PgError.closed)
    assert fd_count() == initial
    return
  }
  if mode == "transaction" {
    var db = Client.unix(path, uid, "sweat", "postgres", secret, 5000u64) else panic("fixture connect")
    expect(migrate(inout db, plan()), PgError.transaction)
    assert !db.is_open()
    return
  }
  if mode == "invalid" {
    let invalid_byte = String.from_byte(255u8)
    expect(Client.unix(path, uid, invalid_byte, "postgres", secret, 100u64), PgError.invalid)
    expect(Client.unix(path, uid, "sweat", invalid_byte, secret, 100u64), PgError.invalid)
    expect(Client.unix(path, uid, "bad\0user", "postgres", secret, 100u64), PgError.invalid)
    expect(Client.unix(path, uid, "sweat", "", secret, 100u64), PgError.invalid)
    expect(Client.unix(path, uid, "sweat", "postgres", b"", 100u64), PgError.invalid)
    expect(Client.unix(path, uid, "sweat", "postgres", b"a\0", 100u64), PgError.invalid)
    expect(Client.unix(path, uid, "sweat", "postgres", secret, 0u64), PgError.invalid)
    expect(Client.unix("relative", uid, "sweat", "postgres", secret, 100u64), PgError.invalid)
    return
  }
  if mode == "peer" {
    expect(Client.unix(path, uid + 1u32, "sweat", "postgres", secret, 2000u64), PgError.peer)
    return
  }
  if mode == "auth" {
    expect(Client.unix(path, uid, "sweat", "postgres", secret, 5000u64), PgError.authentication)
    return
  }
  if mode == "timeout" {
    expect(Client.unix(path, uid, "sweat", "postgres", secret, 60u64), PgError.timeout)
    return
  }
  if mode == "size" {
    expect(Client.unix(path, uid, "sweat", "postgres", secret, 2000u64), PgError.limit)
    return
  }
  var db = Client.unix(path, uid, "sweat", "postgres", secret, 5000u64) else panic("startup failed")
  assert db.transaction() == Transaction.idle
  if mode == "real" {
    real(inout db)
    let initial = fd_count()
    check_pool(path, secret)
    assert fd_count() == initial
    check_migrations(path, secret)
    assert fd_count() == initial
  } else if mode == "bench" {
    var q = Query.new("SELECT $1::int + 7 AS total")
    q.bind("35")
    for _run in 0..BENCH_ROUNDS {
      let start = monotonic_ns()
      for _i in 0..1000 {
        let data = db.query(q) else panic("benchmark query")
        assert first(data) == "42"
      }
      let elapsed = monotonic_ns() - start
      println("{elapsed}")
    }
  } else {
    var q = Query.new("SELECT $1::text")
    q.bind("value")
    if mode == "protocol" {
      expect(db.query(q), PgError.protocol)
      assert !db.is_open()
    } else if mode == "limit" {
      expect(db.query(q), PgError.limit)
      assert !db.is_open()
    } else if mode == "closed" {
      expect(db.query(q), PgError.closed)
      assert !db.is_open()
    } else {
      let data = db.query(q) else panic("fixture query")
      assert first(data) == "value"
    }
  }
  db.close()
  db.close()
  let q = Query.new("SELECT 1")
  expect(db.query(q), PgError.closed)
}

fn main() io {
  check()
  assert heap_live_count() == 0
}
'''


def u32(n):
    return struct.pack('!I', n)


def packet(tag, body=b''):
    return tag + u32(4 + len(body)) + body


def recv(peer, size):
    assert 0 <= size <= 65536
    data = bytearray()
    while len(data) < size:
        part = peer.recv(size - len(data))
        assert part, 'incomplete message'
        data.extend(part)
    return bytes(data)


def read_message(peer, kind):
    assert recv(peer, len(kind)) == kind
    return recv(peer, struct.unpack('!I', recv(peer, 4))[0] - 4)


def handshake(peer, fault):
    startup = read_message(peer, b'')
    assert startup == u32(196608) + b'user\0sweat\0database\0postgres\0client_encoding\0UTF8\0\0'
    if fault == 'timeout':
        return
    if fault == 'size':
        peer.sendall(b'R' + u32(0xffffffff))
        return
    if fault in ('cleartext', 'md5', 'trust'):
        request = {'cleartext': u32(3), 'md5': u32(5) + b'1234', 'trust': u32(0)}
        peer.sendall(packet(b'R', request[fault]))
        return
    peer.sendall(packet(b'R', u32(10) + b'SCRAM-SHA-256\0\0'))
    first = read_message(peer, b'p')
    mechanism, rest = first.split(b'\0', 1)
    assert mechanism == b'SCRAM-SHA-256'
    assert rest[:4] == u32(len(rest) - 4)
    initial = rest[4:]
    assert initial.startswith(b'n,,n=,r=')
    nonce = initial[8:]
    assert len(base64.b64decode(nonce, validate=True)) == 18
    salt = b'fixture-salt-123'
    combined = nonce + b'server-random'
    challenge = b'r=' + combined + b',s=' + base64.b64encode(salt) + b',i=4096'
    invalid = {
        'nonce': challenge.replace(nonce, b'wrong'),
        'short': challenge.replace(combined, nonce),
        'rounds': challenge.replace(b'4096', b'99999999'),
        'weak': challenge.replace(b'4096', b'1'),
        'extra': challenge + b',i=4096',
        'salt': challenge.replace(base64.b64encode(salt), b'!'),
    }
    peer.sendall(packet(b'R', u32(11) + invalid.get(fault, challenge)))
    if fault in invalid:
        return
    # Independently check both SCRAM proofs using only the fixture secret.
    response = read_message(peer, b'p')
    final = b'c=biws,r=' + combined
    transcript = b','.join([initial[3:], challenge, final])
    salted = hashlib.pbkdf2_hmac('sha256', b'fixture-only-password', salt, 4096)
    client_key = hmac.digest(salted, b'Client Key', 'sha256')
    stored = hashlib.sha256(client_key).digest()
    signature = hmac.digest(stored, transcript, 'sha256')
    proof = bytes(a ^ b for a, b in zip(client_key, signature))
    assert response == final + b',p=' + base64.b64encode(proof)
    server_key = hmac.digest(salted, b'Server Key', 'sha256')
    expected = hmac.digest(server_key, transcript, 'sha256')
    if fault == 'signature':
        expected = bytes(32)
    peer.sendall(packet(b'R', u32(12) + b'v=' + base64.b64encode(expected))
                 + packet(b'R', u32(0)) + packet(b'Z', b'I'))
    if fault in ('signature', 'pool'):
        return
    # SQL and value travel in different messages, even for one parameter.
    assert read_message(peer, b'P') == b'\0SELECT $1::text\0\0\0'
    assert read_message(peer, b'B') == b'\0\0\0\0\0\x01' + u32(5) + b'value\0\0'
    assert read_message(peer, b'D') == b'P\0'
    assert read_message(peer, b'E') == b'\0' * 5
    assert read_message(peer, b'S') == b''


def read_plain_query(peer, sql):
    assert read_message(peer, b'P') == b'\0' + sql + b'\0\0\0'
    assert read_message(peer, b'B') == b'\0' * 8
    assert read_message(peer, b'D') == b'P\0'
    assert read_message(peer, b'E') == b'\0' * 5
    assert read_message(peer, b'S') == b''


def pool_fixtures(runner, path, listener):
    for mode in ('partial', 'reset', 'dirty', 'transaction'):
        with subprocess.Popen([*runner, mode, path]) as client:
            with listener.accept()[0] as peer:
                peer.settimeout(6)
                handshake(peer, 'pool')
                if mode == 'partial':
                    # Startup of slot two fails. Slot one must close too.
                    with listener.accept()[0] as second:
                        second.settimeout(6)
                        handshake(second, 'trust')
                        assert second.recv(1) == b''
                else:
                    ready = packet(b'1') + packet(b'2') + packet(b'n')
                    if mode == 'transaction':
                        read_plain_query(peer, b'BEGIN ISOLATION LEVEL READ COMMITTED')
                        # Never run migration SQL without an active transaction.
                        peer.sendall(ready + packet(b'C', b'BEGIN\0') + packet(b'Z', b'I'))
                    else:
                        read_plain_query(peer, b'DISCARD ALL')
                        if mode == 'reset':
                            peer.sendall(packet(b'E', b'CXX000\0\0') + packet(b'Z', b'I'))
                        else:
                            peer.sendall(ready + packet(b'C', b'DISCARD ALL\0') + packet(b'Z', b'T'))
                assert peer.recv(1) == b'', mode
            assert client.wait(timeout=6) == 0, mode


def fixtures(runner, directory):
    start = packet(b'1') + packet(b'2')
    one = b'\0\x01'
    description = packet(b'T', one + b'name\0' + struct.pack('!IHIHIH', 0, 0, 25, 65535, 0, 0))
    rows = start + description
    done = packet(b'C', b'SELECT 1\0') + packet(b'Z', b'I')
    valid = rows + packet(b'D', one + u32(5) + b'value') + done
    cases = [(mode, mode, b'') for mode in ('peer', 'timeout', 'size')]
    cases += [('auth', fault, b'') for fault in ('cleartext', 'md5', 'trust', 'nonce', 'short',
                                                  'rounds', 'weak', 'extra', 'salt', 'signature')]
    cases += [
        ('success', '', valid),
        ('protocol', '', b'1' + u32(3)),
        ('protocol', '', packet(b'2')),
        ('protocol', '', packet(b'1', b'x') + packet(b'2')),
        ('protocol', '', rows + packet(b'D', b'\0\0')),
        # Never read the low byte of a truncated length from the next message.
        ('protocol', '', rows + packet(b'D', one + b'\0\0\0') + done),
        ('protocol', '', rows + packet(b'D', one + u32(0xfffffffe))),
        ('protocol', '', rows + packet(b'D', one + u32(4) + b'a')),
        ('protocol', '', rows + packet(b'D', one + u32(2) + b'a\0')),
        ('protocol', '', rows + packet(b'D', one + u32(2) + b'\xe2\x80') + done),
        ('protocol', '', rows + packet(b'D', one + u32(3) + b'\xed\xa0\x80') + done),
        ('protocol', '', valid.replace(b'name', b'\xf4\x90\x80\x80')),
        ('protocol', '', valid.replace(b'SELECT', b'SELE\xc0\xaf')),
        ('protocol', '', rows + packet(b'C', b'no terminator')),
        ('protocol', '', rows + done[:-1] + b'X'),
        ('protocol', '', packet(b'E', b'C!2345\0\0')),
        ('protocol', '', packet(b'S', b'client_encoding\0LATIN1\0')),
        ('limit', '', start + packet(b'T', struct.pack('!H', 513))),
        ('limit', '', rows + b'D' + u32(8388608)),
        ('closed', '', rows + b'D' + u32(15) + one),
    ]
    path = directory / 'fixture.sock'
    path.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(1)
        listener.settimeout(4)
        pool_fixtures(runner, path, listener)
        for mode, fault, reply in cases:
            with subprocess.Popen([*runner, mode, path]) as client:
                with listener.accept()[0] as peer:
                    peer.settimeout(6)
                    if mode != 'peer':
                        handshake(peer, fault)
                    if mode == 'success':
                        for byte in reply:
                            peer.sendall(bytes([byte]))
                            time.sleep(.0002)
                    elif reply:
                        peer.sendall(reply)
                    if mode == 'closed':
                        peer.shutdown(socket.SHUT_WR)
                    assert peer.recv(1) == b'', (mode, fault)
                assert client.wait(timeout=6) == 0, (mode, fault, reply[:128])


def live(runner, directory, bindir, bench):
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        work = Path(tmp)
        data = work / 'data'
        password = work / 'password'
        password.write_text('fixture-only-password\n')
        subprocess.run([bindir / 'initdb', '-D', data, '--auth=scram-sha-256', '--username=sweat',
                        '--pwfile', password, '--no-sync', '--locale=C', '--encoding=UTF8'],
                       check=True, timeout=30, stdout=subprocess.DEVNULL)
        password.unlink()
        # Only a Unix socket inside this private temporary directory.
        sock = work / '.s.PGSQL.5432'
        with subprocess.Popen([bindir / 'postgres', '-D', data, '-k', work, '-p', '5432',
                               '-c', 'listen_addresses=', '-c', 'log_min_messages=fatal',
                               '-c', 'unix_socket_permissions=0700'], cwd=work) as server:
            try:
                for _ in range(150):
                    assert server.poll() is None
                    pid = data / 'postmaster.pid'
                    if sock.exists() and pid.exists() and pid.read_text().rstrip().endswith('ready'):
                        break
                    time.sleep(.02)
                else:
                    raise AssertionError('temporary PostgreSQL server never became ready')
                subprocess.run([*runner, 'real', sock], check=True, timeout=20)
                if bench:
                    from statistics import median
                    output = subprocess.check_output([*runner, 'bench', sock], text=True, timeout=25 + bench)
                    samples = list(map(int, output.splitlines()))[1:]
                    assert len(samples) == bench
                    print(f"{bench*1000} verified SELECTs in {sum(samples)/1e9:.3f}s")
                    print(f'{1e12/median(samples):,.0f} parameterized SELECTs/s')
            finally:
                server.terminate()
                server.wait(timeout=8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    parser.add_argument('--bindir', type=Path, help='directory containing initdb and postgres')
    parser.add_argument('--bench', action='store_true')
    parser.add_argument('--aarch64', action='store_true')
    parser.add_argument('--bench-rounds', type=int, default=5, help='timed batches after one warmup')
    opts = parser.parse_args()
    if not 1 <= opts.bench_rounds <= 100000:
        parser.error('--bench-rounds must be in 1..100000')
    bindir = opts.bindir.resolve() if opts.bindir else None
    if not bindir and shutil.which('initdb'):
        bindir = Path(shutil.which('initdb')).parent
    if bindir and not os.getuid():
        if opts.bindir:
            parser.error('initdb requires an unprivileged user')
        bindir = None
    if opts.bench and not bindir:
        parser.error('--bench needs a PostgreSQL server')
    with tempfile.TemporaryDirectory(prefix='sweat-pg-') as tmp:
        directory = Path(tmp)
        app = directory / 'check'
        (app / 'src').mkdir(parents=True)
        (app / 'src/main.swt').write_text(PROGRAM.replace('BENCH_ROUNDS', str(opts.bench_rounds + 1)))
        (app / 'sweat.json').write_text(json.dumps({
            'name': 'check_postgres', 'dependencies': {'postgres': {'path': str(ROOT / 'packages/postgres')}},
            'lints': {'unsafe': 'forbid', 'unused_must_use': 'deny'}}))
        exe = directory / 'run'
        flags = [([], ['--no-opt', '--features', 'leak-check']), ([], ['--release'])]
        if opts.aarch64:
            qemu = shutil.which('qemu-aarch64-static') or shutil.which('qemu-aarch64')
            if not qemu:
                parser.error('--aarch64 requires qemu-aarch64-static or qemu-aarch64')
            flags.append(([qemu], ['--release', '--target', 'aarch64-linux']))
        for prefix, extras in flags:
            subprocess.run([opts.compiler.resolve(), 'build', app, '--no-cache', '--human', '-o', exe, *extras],
                           check=True, timeout=45)
            ok, reason = assert_zero_libc_pie(exe)
            assert ok, reason
            runner = [*prefix, exe]
            subprocess.run([*runner, 'invalid', directory / 'missing'], check=True, timeout=5)
            fixtures(runner, directory)
            if bindir:
                live(runner, directory, bindir, opts.bench_rounds if opts.bench and extras == ['--release'] else 0)
            print('PostgreSQL checks passed', *extras)
    print('Live server:', bindir or 'skipped, use --bindir as an unprivileged user to include live tests')


if __name__ == '__main__':
    main()
