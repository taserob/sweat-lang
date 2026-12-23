# Typed messages/model runner (`sweat_ui.runner`)

A reusable Elm/Blood-style UI loop on top of the existing `UiApp` +
`ElementTree` pieces: a pure `view` builds an `ElementTree` from the model,
an effect-polymorphic reducer turns typed messages into the next model, and
the runner owns framing, input pumping, command draining, bounds, and window
cleanup. It adds no renderer and no new element model; the default surface
is the same CPU software renderer as the gallery.

## Blood mapping

| Blood (`pkg/ui/app`) | Sweat (`sweat_ui.runner`) |
|---|---|
| `ui.app.run(title, w, h, state, draw, on) -> u8` (0 clean, 2 open failed) | `run_headless(...)` / `run_native_app(...)` -> `Outcome[M]`; `outcome.exit_code()` is 0 clean, 2 failed |
| `draw: (S, mut View<Msg>)` | `view: fn(M) -> ElementTree` (pure; returns a fresh tree per frame) |
| `on: (mut S, move Msg, mut Cmds<Msg>)` | `update: fn(M, Msg, Cmds[Msg]) E -> Update[M, Msg]` (functional: returns next model + commands) |
| `ui.Cmds` (`send`, `quit`, `invalidate`) | `Cmds.send`, `Cmds.request_quit()`, `Cmds.invalidate()` |
| `ui.App<Msg>` + `ui.dispatch(mut w, mut app, msg)` | `Runner[M, Msg]` + free `dispatch(inout r, msg, update)`, `present_frame(...)` |
| `ui.FakeShell` / headless tests | `run_headless` + `ScriptStep` list; or `run_native_with_app` on a headless `UiApp` |
| `Runner.next(...) -> bool` multi-window pump | `run_native(inout r, view, update, on_action)` (single window; see Limits) |

Elements in Sweat carry a `U32` action token (`Element.on_click(token)`)
instead of an embedded message, so the runner translates clicks back to
typed messages with a pure `on_action: fn(U32) -> Option[Msg]` you supply.

## API

```text
pub struct Cmds[Msg] { pub queue: List[Msg], pub quit: Bool, pub frame: Bool }
pub struct Update[M, Msg] { pub model: M, pub cmds: Cmds[Msg] }

pub struct RunnerConfig {
  pub max_frames: USize        // 0 = unbounded
  pub max_dispatches: USize    // 0 = unbounded
  pub max_cmds_per_step: USize // 0 = unbounded
  pub max_idle: USize          // native only: idle iterations before stopping; 0 = unbounded
  pub idle_ms: U64             // native only: sleep per idle iteration
}
// RunnerConfig.standard()  bounded(frames, dispatches)  for_tests(frames, dispatches)

pub enum ScriptStep { click(x, y), pointer_move(x, y), key(code, mods), wheel(delta), resize(width, height), frame }

pub struct Outcome[M] {
  pub model: M, pub frames: USize, pub dispatches: USize,
  pub quit: Bool, pub exhausted: Bool, pub failed: Bool, pub closed: Bool,
  pub reason: String, pub tree_json: String,
}

pub fn run_headless[M, Msg, effect E](title, width, height, theme, model,
  initial: List[Msg], steps: List[ScriptStep], cfg, view, update, on_action) io, E -> Outcome[M]
pub fn run_native_app[M, Msg, effect E](title, width, height, theme, model,
  initial, cfg, view, update, on_action) io, E -> Outcome[M]
pub fn run_native_with_app[M, Msg, effect E](app: UiApp, model, initial, cfg,
  view, update, on_action) io, E -> Outcome[M]
```

`Runner[M, Msg]` is also public for manual loops: `Runner.headless/open/with_app`,
`send` (queue an external message), `apply_step`, `close` (idempotent), and
`finish` (close + take the model back as an `Outcome`).

## Consumer recipe

From a separate package depending on this library:

```json
{ "name": "my_app", "src": "src",
  "dependencies": { "sweat_ui": { "path": "/path/to/packages/sweat-ui" } } }
```

```sweat
module my_app.main

use sweat_ui.color (Color, Theme)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.layout (Rect)
use sweat_ui.runner (Cmds, RunnerConfig, ScriptStep, Update, run_headless, step_click)

/// User-defined capability. The reducer may perform it; the host must
/// handle it around the run (or declare it), or compilation fails E0801.
pub effect Announce {
  fn say(msg: String) -> Unit
}

pub struct Model {
  pub count: Int
  pub checked: Bool
}

pub enum Msg {
  inc
  toggle
}

fn view(model: Model) -> ElementTree {
  var tree = ElementTree.new()
  let style = ElementStyle.new(Color.rgb(20u8, 100u8, 220u8), Color.rgb(255u8, 255u8, 255u8))
  assert tree.push(Element.new(1u32, "button", Rect.new(36.0, 68.0, 170.0, 40.0), style).text("INC {model.count}").on_click(1u32))
  assert tree.push(Element.new(2u32, "button", Rect.new(224.0, 68.0, 170.0, 40.0), style).text("TOGGLE").on_click(2u32))
  tree
}

fn update(model: Model, msg: Msg, cmds: Cmds[Msg]) Announce -> Update[Model, Msg] {
  var m = model
  var c = cmds
  match msg {
    .inc {
      m.count += 1
      perform Announce.say("inc to {m.count}")
      if m.count < 3 { c.send(Msg.inc) }   // follow-up message, dispatched in order
    }
    .toggle { m.checked = !m.checked }
  }
  Update(model: m, cmds: c)
}

fn on_action(action: U32) -> Option[Msg] {
  if action == 1u32 { return Option.some(Msg.inc) }
  if action == 2u32 { return Option.some(Msg.toggle) }
  Option.none
}

fn main() io {
  var said: List[String] = List.empty()
  var steps: List[ScriptStep] = List.empty()
  steps.push(step_click(100.0, 80.0))
  let none_yet: List[Msg] = List.empty()
  let out = handle {
    run_headless("counter", 640i32, 400i32, Theme.dark(),
      Model(count: 0, checked: false), none_yet, steps,
      RunnerConfig.for_tests(16usize, 64usize), view, update, on_action)
  } with Announce {
    fn say(msg, resume) {
      said.push(msg)
      resume(())
    }
  }
  // out.model.count == 3 (initial click chains twice), out.exit_code() == 0,
  // out.closed == true, said == ["inc to 1", "inc to 2", "inc to 3"]
}
```

Removing the `handle` (and not declaring `Announce` on `main`) is a compile
error, `E0801` (unhandled effect): the runner is effect-polymorphic in `E`,
so the reducer's capability requirement propagates to the caller instead of
being silently dropped. `tests/test_ui_runner.py` asserts exactly this.

## Semantics

**Frame.** `begin_frame` → `view(model)` builds a fresh tree → `tree.draw`
paints and collects clicked action tokens → `end_frame` presents → each
token is mapped through `on_action` and dispatched in order. Model changes
from a click therefore appear in the *next* presented frame; `Outcome.tree_json`
is the last presented tree (captured at draw time).

**Dispatch.** One external message is run through `update`; messages it
`sends` are drained breadth-first, in order, before the next frame.
`request_quit()` stops after the current message and drops the rest of the
queue. Each update marks the app dirty so the native loop presents
another frame without new input. `invalidate()` makes that request
explicit. After `close()`, dispatch, presentation and input return false.

**Headless runs.** `initial` messages are dispatched first, then one frame
is presented, then each `ScriptStep` is applied and followed by exactly one
frame. Replaying the same steps and initial messages is bit-for-bit
deterministic (same counters, same tree JSON, same effect announcements).

**Native pump.** Each iteration polls `UiApp.pump_events()`, dispatches
queued external messages (`Runner.send`), presents a frame only when the
app is dirty, and otherwise sleeps `cfg.idle_ms`. The loop ends when the
window closes, the reducer quits, `max_frames` presented frames are reached,
or `max_idle` consecutive idle iterations pass.

**Bounds.** Exceeding `max_dispatches`, `max_cmds_per_step` (messages
generated within one top-level dispatch), or `max_frames` fails the run
with a named `reason` (`"dispatch bound exceeded"`,
`"command bound exceeded"`, `"frame bound exceeded"`). `RunnerConfig.for_tests`
sets tight ceilings plus a small idle ceiling so pump tests terminate.

**Cleanup and failures.** Every exit path — quit, exhaustion, bound,
present failure, rejected resize, window never opened — closes the app
exactly once before the `Outcome` is built (`closed == true`, no panic, no
assert). `exit_code()` is 2 when `failed` is true (`"open failed"`,
`"window not open"`, `"present failed"`, `"resize rejected"`, or a bound),
and 0 otherwise.

## Testing

```bash
python3 tests/test_ui_runner.py --compiler ./build/sweat-stage2
```

The test builds the consumer above (plus quit/spin/resize/open-failure
modes) in a temporary directory, runs it natively on Linux, checks the
unhandled-effect program is rejected with `E0801`, and — when
`qemu-aarch64-static` is available on x86-64 — cross-compiles for
`aarch64-linux` and replays the same modes under QEMU.

## Focus, timers and asynchronous work

Call `cmds.focus(key)` in an update that reveals a control. The next
frame resolves the last request against the new view. Zero, a missing
key or a disabled control clears focus. `cmds.invalidate()` requests a
frame. Every reducer update also marks the view dirty.

`cmds.after(slot, delay_ms, msg)` schedules a message. Reusing a slot
replaces the previous operation. `cmds.cancel(slot)` revokes it. The
convenience runners have slots 0 through 63. The native runner reads
`monotonic_ms()` and shortens its idle sleep for the next deadline.
Script time starts at zero; `step_advance(ms)` moves it forward without
sleeping. A timer fires at the first clock reading at or after its
deadline. Equal deadlines preserve insertion order, and each update
can cancel a later delivery. Keep `max_cmds_per_step` positive to cap
immediate timer chains. Overflow and invalid slots fail the run.

For service I/O, drive the runner manually:

1. Create a `sweat_ui.work.Work[Msg]` with `Work.new(slot_count)` for
   each window. After dispatch, call `advance(inout r, inout work, now_ms,
   update)` with nondecreasing times. This applies the queued commands.
2. A reducer calls `cmds.start(slot, msg)`. `work.claim(slot)` returns a
   `ServiceCall[Msg]` once. Send the message to your service and keep
   the ticket. The convenience loops reject unhandled service requests.
3. On the UI thread, run `work.complete(call, reply)` and dispatch only
   the returned `some` message. A late, duplicate or foreign reply returns
   `none`. A cancelled ticket revokes delivery. The host owns cancellation
   and cleanup of any external I/O already started.
4. Call `work.close()` and `r.close()` on exit. Both tolerate a second
   call. Closing the work queue drops pending payloads and revokes tickets.

See [pool deadlines](../pool/README.md#cancellable-deadlines) for the
queue's memory and ordering guarantees.

## Limits

- Single window. There is no multi-window `Runner` yet.
- Callbacks take the model by value (Sweat fn-types have no `inout`
  parameters), so `view`/`update` should treat `Model` as Copy-friendly
  value state (scalars, strings, lists). The runner moves the returned
  model back in after each dispatch.
- `view` is pure and effect-free by design; capabilities belong in the
  reducer's effect row `E`. `on_action` is pure too.
- Input is what `UiApp`/`InputState` already provide (pointer, wheel,
  key codes, focus traversal via tab keys). No IME, accessibility bridge,
  or OS-level text input is added.
- The native path uses `UiApp.open` and the CPU renderer; GPU backends
  remain the opt-in features documented in the package README.
