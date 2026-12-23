# Multiple windows (`sweat_ui.windows`, SWT-089)

`Windows[M, Msg]` owns several independent windows at once. Every live
window is a **real, separate owner pair**: its own `Runner[M, Msg]`
(UiApp surface, model, tree, bounds, clock) and its own
`Work[Msg]` (timer/service slots and clock). Nothing — model, queue,
focus, scale, timers or service tickets — is shared between windows,
so two windows may use identical local element keys, slot indices and
messages without leaking state into each other.

This module is bookkeeping and scheduling only. It opens surfaces
through the existing headless/native `UiApp` paths and performs **no
OS window operations itself**. A platform desktop module (the Linux
Wayland/X11 module is being written separately) owns real OS windows;
it drives this module and answers its host requests (fullscreen, see
below). Nothing here imports a desktop backend.

## Handles are revocable tickets

`open_window` returns an opaque `WindowHandle`: a pool ticket
(owner UUID + generation, from `packages/pool`) naming one *occupation*
of a slot. Copying a handle is harmless; using it is checked against
the live pool on every call:

- after the window closes, every operation through its old handle
  returns `false`/`none`/`CloseOutcome.stale`;
- after the slot is **reopened**, the old handle still fails (new
  generation) and cannot address, queue into, focus, resize or
  fullscreen-answer the new window;
- a handle from another `Windows` manager is foreign (different pool
  owner) and fails the same way;
- a `ServiceCall` ticket from a closed window's Work cannot complete
  on the reopened window (a fresh Work has a fresh pool owner) or on
  any sibling window.

Closing a window runs cleanup in this order: the ticket is revoked and
the window stops being active, then the entry is destroyed —
bounded queue dropped, `Work.close()` (pending timers/services
revoked, payloads dropped), `Runner.close()` (surface closed exactly
once). `force_close` and `close_all` are idempotent in effect: repeat
calls see a stale handle / zero live windows, never a double close.

## API sketch

```text
Windows.new(max_windows, queue_capacity, work_slots) io
open_window(spec, model, cfg) io -> Option[WindowHandle]        // headless surface
open_native_window(spec, model, cfg) io -> Option[WindowHandle] // Runner.open surface
send(h, msg) -> Bool                 // bounded per-window queue
queued(h) / dropped_sends(h) -> Option[USize]
pump_window(inout wins, h, now_ms, budget, view, update, on_action) io, E -> Bool
pump_all(inout wins, now_ms, budget, view, update, on_action) io, E -> USize
advance_window(inout wins, h, now_ms, update) io, E -> Bool      // timers/services only
claim_service(h, slot) -> Option[ServiceCall[Msg]]
complete_service(h, ref call, reply) -> Option[Msg]              // no dispatch
deliver_service(inout wins, h, ref call, reply, update) io, E -> Bool
cancel_work(h, slot) / work_pending(h)
focus_window(h) / is_active(h) / active_handle()
set_focus_key(h, key) / focused_key(h) -> Option[U32]
scale_pct(h) / set_scale(h, pct) / logical_size(h) / physical_size(h) / resize(h, w, h)
request_close(h) io -> CloseOutcome / confirm_close(h) io / cancel_close(h)
force_close(h) io -> Bool / close_all() io -> USize
request_fullscreen(h, want) / host_request(h) / next_host_request()
apply_fullscreen_response(h, response) -> Bool
request_fullscreen_via(h, want, host: fn(Bool) -> FullscreenResponse) -> Bool
fullscreen_state(h) -> Option[FullscreenState]
model_of(h) / frames_of(h)
```

`WindowSpec` carries logical `width`/`height`, `theme`, `scale_pct`
and `close_policy`; `WindowSpec.new(...)` defaults to 100% /
immediate, `WindowSpec.scaled(...)` sets both. Opening validates the
scale (50–400) and that the *physical* size fits the surface bounds
before creating anything; an invalid spec or a full manager returns
`none` and creates/leaks no window.

## Minimal consumer

Two headless windows with identical shapes stay independent: only the
window sent `inc` advances, `pump_all` presents both, and `close_all`
is idempotent.

```sweat
module windows_example.main

use sweat_ui.color (Color, Theme)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.runner (Cmds, RunnerConfig, Update)
use sweat_ui.windows (WindowSpec, Windows, pump_all)

pub struct Model {
  pub count: Int
}

pub enum Msg {
  inc
}

fn view(model: Model) -> ElementTree {
  var tree = ElementTree.new()
  let style = ElementStyle.new(Color.rgb(20u8, 100u8, 220u8), Color.rgb(255u8, 255u8, 255u8))
  assert tree.push(Element.new(1u32, "button", Rect.new(10.0, 10.0, 120.0, 30.0), style).text("INC {model.count}").on_click(1u32))
  tree
}

fn update(model: Model, msg: Msg, cmds: Cmds[Msg]) -> Update[Model, Msg] {
  var m = model
  match msg {
    .inc { m.count += 1 }
  }
  Update(model: m, cmds: cmds)
}

fn on_action(action: U32) -> Option[Msg] {
  if action == 1u32 { return Option.some(Msg.inc) }
  Option.none
}

fn main() io {
  var wins: Windows[Model, Msg] = Windows.new(2usize, 4usize, 4usize)
  let a = wins.open_window(WindowSpec.new("a", 200i32, 100i32, Theme.dark()), Model(count: 0), RunnerConfig.for_tests(16usize, 64usize)) else panic("open a")
  let b = wins.open_window(WindowSpec.new("b", 200i32, 100i32, Theme.dark()), Model(count: 0), RunnerConfig.for_tests(16usize, 64usize)) else panic("open b")
  assert wins.send(a, Msg.inc)
  assert pump_all(inout wins, 0u64, 0usize, view, update, on_action) == 2usize
  let ma = wins.model_of(a) else panic("model a")
  let mb = wins.model_of(b) else panic("model b")
  assert ma.count == 1 && mb.count == 0
  assert wins.close_all() == 2usize
  assert wins.close_all() == 0usize
  print("WINDOWS_EXAMPLE_OK\n")
}
```

## Pump order (per window)

`pump_window` runs, deterministically, for that window only:

1. `advance`: submit queued runner commands to its Work and deliver
   due timer messages;
2. drain up to `budget` messages from its bounded queue FIFO
   (0 = all queued; the remainder stays queued for the next pump);
3. `advance` again at the same clock reading, so commands issued by
   step 2 (including zero-delay timers and same-deadline cancels)
   take effect in the same pump;
4. present one frame; clicked actions dispatch, then key focus is
   resolved against the new tree.

Each window's Work clock advances only when *that* window is pumped or
advanced — pumping A to t=50 does not fire B's t=50 timer. If a
reducer quits, a bound fails, or presentation fails, only that window
is destroyed (ticket revoked); siblings keep pumping.
`pump_all` applies this per window in slot order and returns how many
windows presented and remain live.

The pump functions are effect-polymorphic in `E` exactly like the
runner's, so a reducer capability propagates to the host program.

## Bounded queues

`Windows.new(max, queue_capacity, work_slots)` bounds everything the
manager accumulates:

- at most `max` live windows (pool + preallocated slots);
- each window's incoming queue holds at most `queue_capacity`
  messages — `send` past capacity returns false and increments that
  window's `dropped_sends` (sibling queues are unaffected);
- each window's Work has `work_slots` timer/service slots;
- fullscreen host state is one request slot per window (latest wins).

`Runner.send`'s unbounded inbox is deliberately not used; the bounded
queue above is the only external entry point.

## Focus: two independent notions

- **Active window** (`focus_window`/`is_active`/`active_handle`): the
  OS-focused window. A newly opened window becomes active; closing the
  active window clears active (no silent fallback).
- **Key focus** (`set_focus_key`/`focused_key`): per-window keyboard
  focus, resolved by the runner against that window's next tree
  (missing/disabled/0 clears). Identical key numbers in two windows
  are independent elements; focusing, refocusing or closing one window
  never moves another window's key focus.

## Scale and resize

Sizes in a spec and in `resize` are *logical*; the surface is backed
at `ceil(logical * scale_pct / 100)` physical units, per window.
`set_scale` (50–400) re-backs only that window at its current logical
size and keeps the old scale on failure; `physical_size` reports the
surface the app actually backs, `logical_size` the requested logical
size. There is no global scale in this module.

## Close policies

`request_close` is the host/user request and is policy-bound:

| Policy | `request_close` result | Window |
|---|---|---|
| `immediate` | `closed` | destroyed now |
| `confirm` | `vetoed`, `close_pending == true` | stays live and keeps processing messages until `confirm_close` (or `force_close`) |
| `ignore` | `ignored`, counter grows | stays live until `force_close`/`close_all` |

`force_close(h)` is unconditional owner cleanup; `close_all()` destroys
every live window regardless of policy, revokes all tickets, counts
what it closed, and shuts the manager down (`open_window` then fails;
a second `close_all` returns 0). A reducer `quit` is the app's own
decision, not a host close request: it closes that window under any
policy.

## Fullscreen: request ≠ actual

`request_fullscreen(h, want)` only records `requested` and marks the
request `pending` — `actual` (`FullscreenState.actual`) never changes
on request. The host drains requests with `host_request(h)` /
`next_host_request()` and answers with `apply_fullscreen_response`:

- `granted` — `actual := requested`, pending cleared;
- `denied` — pending cleared, `actual` unchanged;
- `deferred` — still pending, `actual` unchanged (the host, e.g. a
  compositor, has not answered yet).

Responses with no pending request, or for stale handles — including a
late answer addressed to a window that has since closed and reopened
in the same slot — are rejected with no effect on the new window.
`request_fullscreen_via(h, want, host)` is the synchronous form for
hosts that can answer immediately: it records the request, calls the
injected `fn(Bool) -> FullscreenResponse`, and applies its answer.

## Testing

```bash
python3 tests/test_ui_windows.py --compiler ./build/sweat-stage2
```

The consumer builds two-plus real headless windows and checks:
identical local keys with independent focus; a bounded queue filling
in one window only; independent clocks/timers; service
claim/complete/deliver routed to the owning window only (stale,
duplicate and cross-window replies rejected); independent scale and
resize; confirm/ignore/immediate close policies; close-then-reopen
with pending timer+service work rejecting every old handle, event,
service ticket and fullscreen answer while the sibling window keeps
updating; capacity and invalid-open rejection; quit isolation; and
`close_all` cleanup (repeated, with no live windows left). The
consumer also carries an inline test run under `--check-leaks`, an
unhandled-effect (`E0801`) rejection for the pump, and an AArch64
replay under QEMU when available.

## Limits

- Windows are the existing headless/native `UiApp` surfaces. Real OS
  windows, move/minimize/fullscreen *application* to the OS, and
  per-window event pumping from a display server belong to the
  separate desktop module; this module's host-request slot is the
  seam it will use.
- `model_of` returns the model by value (models are Copy-friendly
  value state, as with the runner callbacks).
- Scalar getters (`queued`, `scale_pct`, `focused_key`, …) take
  `inout self`: entries are resource owners extracted and restored
  around each access, which is also what makes stale-handle rejection
  uniform.
- A pump presents at most one frame and drains at most `budget`
  queued messages per call; pacing/idle sleeping is the caller's
  loop (`RunnerConfig` bounds still apply inside each runner).
