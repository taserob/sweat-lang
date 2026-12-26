"""Exercise distributed jobs against an isolated local Valkey or Redis process."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''module worker_test.main

use redis (Client, Command)
use redis_jobs (Queue, Job, QueueError, Decision, Step)
use std.env (args)
use std.io (println)
use std.rt (heap_live_count)
use std.time (sleep_ns)

fn expect[T](result: Result[T, QueueError], wanted: QueueError) {
  match result {
    .ok(_) { panic("expected failure") }
    .err(e) { assert e == wanted }
  }
}

fn accept(job: Job) io -> Decision {
  assert job.attempt == 1
  Decision.done
}

fn claim(ref q: Queue, inout db: Client) io -> Job {
  let x = q.claim(inout db) else panic("claim")
  match x {
    .job(job) { job }
    _ { panic("expected a job") }
  }
}

fn run_tests(path: String) io {
  var db = Client.unix(path, 2000u64) else panic("connect")
  var other = Client.unix(path, 2000u64) else panic("connect")
  let q = Queue.new("test", 1, 2, 5000) else panic("queue")
  let wrong = Queue.new("test", 2, 2, 5000) else panic("config")
  expect(q.push(inout db, "bad id", "x"), QueueError.invalid)
  q.push(inout db, "a", "x\0\r\nreturn 42") else panic("push")
  expect(wrong.counts(inout other), QueueError.configuration)
  expect(q.push(inout db, "a", "x"), QueueError.duplicate)
  expect(q.push(inout db, "b", "x"), QueueError.full)
  let a = claim(q, inout db)
  assert a.id == "a" && a.attempt == 1 && a.payload == "x\0\r\nreturn 42"
  let idle_step = q.work_one(inout other, accept) else panic("idle")
  assert idle_step == Step.idle
  q.renew(inout db, a) else panic("renew")
  expect(q.finish(inout db, a, Decision.retry(86400001u64)), QueueError.invalid)
  let retry = q.finish(inout db, a, Decision.retry(100u64)) else panic("retry")
  assert retry == Step.retried
  expect(q.finish(inout db, a, Decision.done), QueueError.stale)
  let held = q.work_one(inout other, accept) else panic("held")
  assert held == Step.idle
  sleep_ns(140000000u64)
  let b = claim(q, inout other)
  assert b.attempt == 2 && a.id == b.id
  expect(q.renew(inout db, a), QueueError.stale)
  let dead_step = q.finish(inout other, b, Decision.retry(1u64)) else panic("dead")
  assert dead_step == Step.dead
  let summary = q.counts(inout db) else panic("summary")
  assert summary.active == 0 && summary.dead == 1
  expect(q.push(inout db, "b", "x"), QueueError.full)
  let peeked = q.peek_dead(inout db) else panic("peek")
  let item = peeked else panic("item")
  assert item.payload == a.payload && item.attempt == 2
  q.redrive(inout db, item) else panic("redrive")
  expect(q.discard(inout db, item), QueueError.stale)
  let step = q.work_one(inout db, accept) else panic("accept")
  assert step == Step.completed
  q.push(inout db, "a", "new") else panic("reuse")
  let stop = q.work_one(inout db, fn(job: Job) -> Decision {
    assert job.payload == "new"
    Decision.dead
  }) else panic("dead")
  assert stop == Step.dead
  expect(q.discard(inout db, item), QueueError.stale)
  let pending = q.peek_dead(inout db) else panic("dead")
  let current = pending else panic("job")
  q.discard(inout db, current) else panic("discard")
  let empty = q.counts(inout db) else panic("empty")
  assert empty.active == 0 && empty.dead == 0
  let expiring = Queue.new("expiring", 1, 2, 25) else panic("expiry")
  expiring.push(inout db, "crash", "work") else panic("push")
  let previous = claim(expiring, inout db)
  sleep_ns(60000000u64)
  expect(expiring.finish(inout db, previous, Decision.done), QueueError.stale)
  let second = claim(expiring, inout other)
  assert second.attempt == 2
  sleep_ns(60000000u64)
  let exhausted = expiring.work_one(inout db, accept) else panic("exhaust")
  assert exhausted == Step.dead
  let stats = db.execute(Command.new("INFO").arg("commandstats")) else panic("stats")
  match stats {
    .bulk(text) {
      assert text.contains("cmdstat_eval:calls=1,")
      assert text.contains("cmdstat_evalsha:")
    }
    _ { panic("script cache stats") }
  }
  let flushed = db.execute(Command.new("SCRIPT").arg("FLUSH")) else panic("flush")
  match flushed {
    .simple(s) { assert s == "OK" }
    _ { panic("flush rejected") }
  }
  let expired = expiring.counts(inout db) else panic("expired")
  assert expired.active == 0 && expired.dead == 1
  let many = Queue.new("concurrent", 200, 3, 5000) else panic("many")
  for i in 0..200 { many.push(inout db, "item{i}", "{i}") else panic("push many") }
}

fn consume(path: String) io {
  var db = Client.unix(path, 2000u64) else panic("connect")
  let many = Queue.new("concurrent", 200, 3, 5000) else panic("many")
  loop {
    let step = many.work_one(inout db, fn(job: Job) -> Decision {
      assert job.attempt == 1
      assert job.id == "item" + job.payload
      println(job.payload)
      Decision.done
    }) else panic("work")
    if step == Step.idle { break }
    assert step == Step.completed
  }
}

fn run() io {
  let argv = args()
  if argv[1usize] == "consume" { consume(argv[2usize]) }
  else { run_tests(argv[2usize]) }
}

fn main() io {
  run()
  assert heap_live_count() == 0
}
'''


def suite(runner, directory, server):
    sock = directory / "db.sock"
    sock.unlink(missing_ok=True)
    with subprocess.Popen([server, "--port", "0", "--unixsocket", sock, "--unixsocketperm", "700",
                           "--save", "", "--appendonly", "no", "--loglevel", "warning"],
                          cwd=directory) as db:
        try:
            for _ in range(100):
                if sock.exists():
                    break
                assert db.poll() is None
                time.sleep(.02)
            assert sock.exists()
            subprocess.run([*runner, "test", sock], check=True, timeout=20)
            workers = [subprocess.Popen([*runner, "consume", sock], text=True, stdout=subprocess.PIPE)
                       for _ in range(4)]
            try:
                seen = []
                for worker in workers:
                    output, _ = worker.communicate(timeout=20)
                    assert worker.returncode == 0
                    seen.extend(map(int, output.splitlines()))
                assert sorted(seen) == list(range(200))
            finally:
                for worker in workers:
                    if worker.poll() is None:
                        worker.kill()
                    worker.wait()
        finally:
            db.terminate()
            db.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--server", type=Path, default=shutil.which("valkey-server") or shutil.which("redis-server"))
    parser.add_argument("--aarch64", action="store_true")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-jobs-") as temp:
        directory = Path(temp)
        (directory / "src").mkdir()
        (directory / "sweat.json").write_text(json.dumps({
            "name": "worker_test",
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
            "dependencies": {"redis": {"path": str(ROOT / "packages/redis")},
                             "redis_jobs": {"path": str(ROOT / "packages/service/redis-jobs")}}
        }))
        (directory / "src/main.swt").write_text(PROGRAM)
        exe = directory / "worker"
        builds = [([], ["--features", "leak-check"]), ([], ["--release"])]
        if opts.aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if not qemu:
                parser.error("QEMU is required with --aarch64")
            builds.append(([qemu], ["--release", "--target", "aarch64-linux"]))
        for runner, flags in builds:
            subprocess.run([opts.compiler.resolve(), "build", directory, "--no-cache", "--human",
                            "-o", exe, *flags], check=True, timeout=60)
            if opts.server:
                # Multicall distributions select server mode from the symlink name.
                suite([*runner, exe], directory, opts.server.absolute())
    if opts.server:
        print("Distributed jobs, retries, dead letters, crash recovery and four concurrent processes passed")
    else:
        print("Compiled jobs only. Live tests skipped. Supply --server or install Redis or Valkey.")


if __name__ == "__main__":
    main()
