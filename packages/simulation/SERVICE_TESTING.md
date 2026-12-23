# Isolated service fixtures, replay transport and CAS/KV histories

Three test-facing modules for services (SWT-059, SWT-061, SWT-062). All
are deterministic: no socket, filesystem, environment or wall clock is
touched unless a function says so (`loopback_exchange`).

## Service fixture (`simulation.fixture`, SWT-059)

A `Fixture` bundles one deterministic fake per service — clock, file,
environment, console and network — and installs all five handlers
(`std.caps.Clock`, `FileSystem`, `Environment`, `Console`, plus this
module's `Network`) in a single `handle`. Nesting the single-effect
combinators cannot propagate the other effects to the body, which is
why the fixture installs one handler block.

```swt
use simulation.fixture (Fixture, Network, run_checked)
use std.caps (Clock, FileSystem, Environment, Console)
use std.io (println)

fn probe() Clock, FileSystem, Environment, Console, Network -> String {
  let mono = perform Clock.monotonic_ns()
  let file = match perform FileSystem.read_bytes("notes") {
    .ok(bs) { String.from_bytes(bs) }
    .err(e) { "err:" + e }
  }
  "mono={mono} file={file}"
}

fn main() io {
  var fx = Fixture.new("demo")
  (inout fx).set_clock_at(1000u64, 2000u64)
  fx.seed_file("notes", "hello".as_bytes())
  let _ = fx.set_env("MODE", "demo")
  fx.register_route("svc", "pong")
  (inout fx).setup() else panic("setup failed")
  let report = run_checked(fx, fn() { probe() }) else panic("run failed")
  println(report)
  (inout fx).teardown()
}
```

- Lifecycle: `setup` validates dependency edges added with
  `add_dependency(service, needs)` — a missing dependency or a cycle is
  rejected before anything starts — then initializes enabled services
  in canonical order (clock, file, env, console, network), recorded in
  `startup_trace()`. If setup fails halfway (inject with
  `fail_setup_at_service`), already-started services are released once,
  in reverse order. `teardown()` releases in reverse order and is a
  no-op when called again, so every started service is released exactly
  once (`shutdown_trace()`).
- `run_checked(fx, body)` returns an error without running the body
  unless the fixture is set up; `run(fx, body)` panics instead.
- Override one handler: seed/mutate a single service
  (`seed_file`, `set_env`, `set_clock_at`, `seed_console`,
  `register_route`, `fail_next_*` on the fakes), or replace just the
  clock handler with `clone_with_clock(wall_ns, mono_ns)`, which shares
  the other four fakes (including seeded state) and starts a fresh
  lifecycle.
- Isolation: each `Fixture.new` builds fresh Box-backed fakes and
  there is no shared or global state, so two fixtures used interleaved
  cannot observe each other's files, variables, clocks, console output
  or routes. The inline test also runs two fixtures on two real OS
  threads (`Thread.start_io`, 40 rounds each): every round's report,
  scratch-file write, console bytes and clock sleeps land only in the
  owning thread's fixture, verified after `join()`.

## Bounded replay transport (`simulation.transport`, SWT-061)

`FakeTransport` replays a script of `Script` events (`connect_ok`,
`connect_refused`, `partial_write(n)`, `partial_read(s)`,
`timeout_after(ms)`, `disconnect`) under a `TransportConfig` bounding
script steps, payload bytes, response bytes and per-read chunk size.
Every operation is traced; `close()` is counted at most once.

```swt
use simulation.transport (FakeTransport, Script, exchange)
use std.io (println)

fn main() io {
  var script: List[Script] = List.empty()
  script.push(Script.connect_ok)
  script.push(Script.partial_write(accepted: 4usize))
  script.push(Script.partial_read(data: "hel"))
  script.push(Script.timeout_after(ms: 50u64))
  script.push(Script.connect_ok)
  script.push(Script.partial_write(accepted: 4usize))
  script.push(Script.partial_read(data: "hello"))
  script.push(Script.disconnect)
  var t = FakeTransport.with_script(script) else panic("bad config")
  let ex = exchange(inout t, "ping", 5usize, true, 40u64, 2usize, 0usize)
  println("status={ex.status} response={ex.response} attempts={ex.attempts} finish_ms={ex.finish_ms} close={ex.close_count} outbox={t.outbox_text()}")
}
```

`exchange` runs over a virtual clock starting at 0ms: a
`timeout_after` event advances it, and passing the deadline fails the
attempt with `timeout`. `expected_len = 0` reads until disconnect
(EOF). `cancel_at_step` (0 = never) aborts after that many operations
with status `cancelled`. Statuses: `ok`, `timeout`, `connect_refused`,
`disconnected`, `cancelled`, `bound_exceeded`, `script_exhausted`,
`closed`.

Retry rule: an attempt repeats only if the request is idempotent or no
byte was accepted yet — a non-idempotent write that partially landed
is never duplicated (`outbox_text()` shows the accepted bytes
verbatim, so assert it equals the payload once). A refused connect
wrote nothing, so it may retry even when non-idempotent.

`TransportTask` drives the same primitives as a
`simulation.virtual_time.CoopTask`: one scripted event per poll,
timeouts become `Step.sleep`, and scope cancellation closes the
transport through `cleanup`, exactly once. The split-response +
timeout + retry scenario above completes at virtual t=50ms with no
socket and no wall-clock sleep.

`loopback_exchange(payload, expected_len, max_chunk)` runs the same
shape over a real TCP loopback socket (ephemeral port, echo server,
chunked reads, each socket closed once). Its inline test compares the
loopback bytes with the scripted fake's reassembled response.

## CAS register and bounded KV histories (`simulation.cas_kv`, SWT-062)

Same taxonomy and `HistoryResult` as the FIFO checker in
`simulation.history`; the JSON adds `"model":"cas-register"` or
`"model":"bounded-kv"` alongside `status`/`coverage`/`searchMode`, so
exhausted bounds (`incomplete`/`bound_reached`), sampled evidence
(`sampling` — can witness `pass`, never `fail`) and exhaustive
verification (`exhaustive`) stay distinguishable.

- Register: `cas_op(id, expected, new_value, success, invoke, respond)`
  and `read_register_op(id, value, invoke, respond)`, checked with
  `check_cas_history` / `check_cas_history_sampled` under a
  `CasConfig` (history bounds plus `initial_value`). Two successful
  claims on one version have no linearization and are rejected;
  a stale read overlapping the winning claim is accepted.
- KV: `put_op`, `get_op`, `delete_op`, `kv_cas_op` (per-key CAS with
  expected/new presence), checked with `check_kv_history` /
  `check_kv_history_sampled` under a `KvConfig` (history bounds plus
  `max_keys`). A history naming more distinct keys than `max_keys` is
  `incomplete`/`bound_reached`, not a silent `fail`. Malformed
  histories (duplicate ids, unknown kinds, empty keys, inverted
  intervals) are errors, not verdicts.

## Tests

```sh
python3 tests/test_simulation_services.py
```

Inline Sweat tests cover each behaviour above (fixture lifecycle and
isolation — interleaved and across two real threads — transport
replay/retry/cancellation/bounds/loopback, CAS and KV verdicts, bounds
vs sampling JSON); the Python test also builds and runs an independent
consumer package using all three modules, then cross-builds the same
consumer for `aarch64-linux` and checks its stdout under
`qemu-aarch64` is identical to the native run (skipped with a message
when QEMU is unavailable).
