# Progress and history checks

Choose the check that fits the question:

- `simulation.progress` (`src/progress.swt`) — fair-cycle / starvation
  checking over a `StateModel`.
- `simulation.history` (`src/history.swt`) — linearizability checking for
  FIFO queue histories.

Both are plain library APIs returning a result value plus a one-object JSON
formatter (`format_progress_json`, `format_history_json`).

## Status taxonomy

Every result carries three independent fields:

| Field | Values | Meaning |
|---|---|---|
| `status` | `pass` / `fail` / `incomplete` / `unreachable` | Verdict: proved, witness found, search ran out of budget/samples, or the condition never occurred so no claim is made. |
| `coverage` | `exhaustive` / `bound_reached` / `sampling` / `unreachable` | How complete the search was. `unreachable` means the watched condition (a named actor, any enabled actor, or any completed operation) never occurred. |
| `search_mode` | `exhaustive` / `bounded` / `sampling` | Which entry point ran. A witness found under bounds or by sampling is still a sound `fail` (progress) or `pass` (history linearization); only completeness differs. |

Sampling never produces `pass` in progress checking and never produces
`fail` in history checking: sampling can only find witnesses.

## Fair cycles (`simulation.progress`)

An **actor** is the prefix of an action name before the first `:`
(`waiter:try` → `waiter`); an action without `:` is its own actor, so
grouping actions by task with `:` prefixes is how a fairness question is
posed. A **starvation witness** is a reachable directed cycle on which some
actor is enabled at every state but never takes a step — looping that cycle
forever respects every transition while the actor makes no progress.

- `check_progress(model, cfg)` enumerates the reachable graph from
  `model.init(cfg.planted)` within `cfg.max_states` / `cfg.max_depth`
  (BFS, deduplicated by `model.encode`), then searches, per candidate
  actor, for a cycle in the subgraph of states where that actor is enabled
  using only other actors’ steps. `cfg.watch_actor = ""` watches any actor.
  The graph is *closed* (coverage `exhaustive`) when no state at the depth
  bound has an unvisited successor and the state bound was not hit.
- `check_progress_sampled(model, cfg)` runs `cfg.samples` seeded walks of
  up to `cfg.sample_steps` steps and reports a repeated-state segment that
  starves an actor enabled throughout the segment.

Planted exercise: the inline `HogModel` loops `hog:step` between two
phases while `waiter:try` is always enabled but never taken
(`starvedActor: "waiter"`, cycle actions `["hog:step", "hog:step"]`). The
fixed model forces the waiter’s step between hog phases and checks
`pass`/`exhaustive`. A one-state budget on the fixed model yields
`incomplete`/`bound_reached` (`truncatedBy: "max_states"`), sampled fixed
walks yield `incomplete`/`sampling`, and watching a nonexistent actor
yields `unreachable`/`unreachable`.

Progress checking does not evaluate `model.check` invariants; pair it with
`simulation.bfs.explore` for safety properties. Cost is the bounded
enumeration plus, per candidate actor, a linear cycle search over the
explored graph.

## Queue linearizability (`simulation.history`)

A history is a `List[HistOp]` (`enqueue_op` / `dequeue_op` constructors)
with invocation/response times on one logical clock; `respond = -1` marks
a pending operation. Operation A must precede B when
`A.respond < B.invoke`; equal times are concurrent. Completed operations
must all appear in a linearization; pending operations may take effect or
be excluded. The sequential spec is a FIFO queue: enqueue appends, dequeue
must return the front value, or empty (`has_value = false`) exactly when
the queue is empty.

- `check_queue_history(ops, cfg)` is a backtracking search over eligible
  operations (real-time predecessors first) with a failed-state memo keyed
  by used/excluded sets and queue contents, bounded by `cfg.max_ops` and
  `cfg.max_search_nodes`. Exhausting the space without a linearization is
  `fail`/`exhaustive`; exceeding a bound is `incomplete`/`bound_reached`
  with `search_mode: "bounded"`.
- `check_queue_history_sampled(ops, cfg)` makes `cfg.samples` seeded greedy
  attempts (random eligible choice; pending operations may be excluded).
  A successful attempt is a sound `pass` with the linearization as witness;
  otherwise `incomplete`/`sampling`.

Planted exercise: enqueue 7 then enqueue 8 both complete before a dequeue
returns 8 — impossible for a FIFO queue — is rejected
`fail`/`exhaustive`, as is the overlapping variant where 7 must precede
the dequeue. The dequeue-returns-7 variants pass, a pending enqueue may
be excluded, and a history with no completed operations is
`unreachable`/`unreachable`. Duplicate ids, unknown kinds and inverted
intervals are errors (`fails String`), not verdicts.

Limits: the sequential spec is queue-only (the search structure is the
reusable part; other specs plug in at `try_apply`). Worst-case search is
exponential in the operation count despite the memo, hence `max_ops`
(default 24) and the node budget. Times are a single logical clock —
real-time tracing must supply comparable timestamps.

## CAS register and bounded KV histories (`simulation.cas_kv`)

`check_cas_history` / `check_cas_history_sampled` check a
compare-and-set register (`cas_op`, `read_register_op` under a
`CasConfig` with `initial_value`); `check_kv_history` /
`check_kv_history_sampled` check a bounded key/value model (`put_op`,
`get_op`, `delete_op`, `kv_cas_op` under a `KvConfig` with `max_keys`).
Both reuse the `HistoryConfig`/`HistoryResult` taxonomy above, with
JSON tagged `"model":"cas-register"` / `"model":"bounded-kv"` so
`bound_reached`, `sampling` and `exhaustive` coverage stay distinct.
Two successful CAS claims on one version (register or key) are
rejected `fail`/`exhaustive`; valid overlap (for example a read that
linearizes before the claim) passes. A history naming more distinct
keys than `max_keys` is `incomplete`/`bound_reached`. See
[SERVICE_TESTING.md](SERVICE_TESTING.md) for the fixture and transport
modules that share this package's test style.

## Verify

```sh
make check-simulation
```

The integration test builds a separate consumer, parses its JSON reports
and checks the starvation cycle, queue history and all four coverage classes.
