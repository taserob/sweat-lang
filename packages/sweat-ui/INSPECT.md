# Sweat UI inspect: headless scenario recorder (SWT-092)

`packages/sweat-ui/src/inspect.swt` (module `sweat_ui.inspect`) records a
deterministic headless UI scenario — sanitized events, a redacted semantic
snapshot, the semantics audit and a layout report per presented frame, plus
an optional pixel hash — and diffs two recordings down to their **first
divergence**. It is built on the existing pieces and changes none of them:
frames come from `sweat_ui.runner`, snapshots/audits/diffs from
`sweat_ui.semantics`, painting from `sweat_ui.app`/`GpuRenderer`.

It adds no renderer, window, element model or OS accessibility bridge.
Recording JSON is deterministic test metadata, exactly like
`ElementTree.to_json` / `SemanticSnapshot.to_json` (see SEMANTICS.md).

## Consuming it from an application (settings recipe)

An app that already has a runner-shaped `view` / `update` / `on_action`
triple (see RUNNER.md) swaps `run_headless` for `run_and_record_headless`.
The reducer stays effect-polymorphic, so an unhandled user effect is still
a compile error (`E0801`), and the returned `RecordedRun[M]` carries both
the usual `Outcome[M]` and the `ScenarioRecording`:

```sweat
module inspect_example.main

use sweat_ui.color (Color, Theme)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.inspect (InspectPolicy, RecordedRun, first_divergence, recordings_equal, run_and_record_headless)
use sweat_ui.layout (Rect)
use sweat_ui.runner (Cmds, RunnerConfig, ScriptStep, Update, step_advance, step_click, step_frame)

pub effect Announce {
  fn say(msg: String) -> Unit
}

pub struct Model {
  pub count: Int
}

pub enum Msg {
  inc
}

fn view(model: Model) -> ElementTree {
  var tree = ElementTree.new()
  let style = ElementStyle.new(Color.rgb(20u8, 100u8, 220u8), Color.rgb(255u8, 255u8, 255u8))
  assert tree.push(Element.new(1u32, "button", Rect.new(36.0, 68.0, 170.0, 40.0), style).text("INC {model.count}").on_click(1u32))
  tree
}

fn update(model: Model, msg: Msg, cmds: Cmds[Msg]) Announce -> Update[Model, Msg] {
  var m = model
  match msg {
    .inc {
      m.count += 1
      perform Announce.say("inc {m.count}")
    }
  }
  Update(model: m, cmds: cmds)
}

fn on_action(action: U32) -> Option[Msg] {
  if action == 1u32 { return Option.some(Msg.inc) }
  Option.none
}

fn scenario(policy: InspectPolicy) io, Announce -> RecordedRun[Model] {
  var p = policy
  p.include_pixels = true          // optional per-frame pixel hash (blocked if any node is sensitive)
  var steps: List[ScriptStep] = List.empty()
  steps.push(step_frame())
  steps.push(step_advance(16u64))   // deterministic script-clock advance; timers due by then fire
  steps.push(step_click(100.0, 80.0))
  var initial: List[Msg] = List.empty()
  initial.push(Msg.inc)
  run_and_record_headless("settings-golden", "settings", 320i32, 200i32, Theme.dark(),
    Model(count: 0), initial, steps,
    RunnerConfig.for_tests(16usize, 64usize), p, view, update, on_action)
}

fn main() io {
  var said: List[String] = List.empty()
  let run_a = handle {
    scenario(InspectPolicy.for_tests())
  } with Announce {
    fn say(msg, resume) {
      said.push(msg)
      resume(())
    }
  }
  var said2: List[String] = List.empty()
  let run_b = handle {
    scenario(InspectPolicy.for_tests())
  } with Announce {
    fn say(msg, resume) {
      said2.push(msg)
      resume(())
    }
  }
  assert !run_a.outcome.failed && run_a.outcome.closed
  assert run_a.outcome.model.count == 2 && said.len() == 2usize && said2.len() == 2usize
  assert recordings_equal(ref run_a.recording, ref run_b.recording)
  let div = first_divergence(ref run_a.recording, ref run_b.recording)
  assert div.identical()             // or inspect div.frame_index/.kind/.key/.diff
  let bytes = run_a.recording.to_json()
  assert bytes.len() > 0usize
  print("INSPECT_EXAMPLE_OK frames={run_a.outcome.frames} count={run_a.outcome.model.count}\n")
}
```

`main` above runs the scenario twice (under `InspectPolicy.for_tests()`,
for a trusted test binary — see the MCP gate below), asserts the two
recordings are identical and that the exported JSON is non-empty, and
prints `INSPECT_EXAMPLE_OK`. To persist a recording instead, export it
with `recording.save_json`.

For apps driven manually (no runner), drive a `ScenarioRecorder` directly:
`record_event` / `record_step` queue sanitized events, then
`record_frame_tree` / `record_frame_snapshot` /
`record_frame_snapshot_with_pixels` / `record_frame_app` attach them to the
next presented frame, and `finish(name)` (consuming) or `recording(name)`
produces the `ScenarioRecording`.

`run_and_record_headless` mirrors `runner.run_script` **including its
Work/timer path**: it owns a `sweat_ui.work.Work[Msg]` (64 slots, as in
`run_script`) and ticks the script clock before the first frame, before
and after each step, and once more at the end (success sets
`Outcome.exhausted`). All deadline/command processing is delegated to
`runner.advance` + `Work` — the recorder never reimplements timer logic,
so timer changes inside those two flow through automatically; only the
tick points are mirrored here. `Cmds.after/cancel` timers fire through
that path (`step_advance(ms)` moves the clock without sleeping) and are
recorded as a `note("timer")` on the next frame; `Cmds.focus` requests
resolve inside `present_frame` and show up in the frame's focused key.
Service commands (`Cmds.start`) fail the recorded run with
`"service command requires a manual host"`, exactly like the convenience
runners — drive `advance`/`Work` manually for service I/O (see RUNNER.md).

## MCP execution gate compatibility

Execution policy mirrors the MCP server gate (`SWEAT_MCP_EXEC=1` /
`SWEAT_MCP_READ_ONLY=1`, as enforced by `sweat_run`, `sweat_test`,
`sweat_simulate` and the `sweat_gate` test stage):

- The pure in-memory functions (`record_*`, `sanitize_*`, `to_json`,
  `first_divergence`, …) never execute application code and never touch
  disk, so they ignore the gate. The host that calls them owns execution.
- The io helpers that *do* execute callbacks or write files recheck the
  gate first, via the policy stored with the recording:
  `run_and_record_headless` opens no window and invokes no `view`/`update`
  when refused (synthetic failed `Outcome`, `recording.gated == true`, the
  exact MCP refusal string in `reason`), and `ScenarioRecording.save_json`
  fails with `IoError(code: 13)` before touching disk. `SWEAT_MCP_READ_ONLY=1`
  refuses outright even when `SWEAT_MCP_EXEC=1` is set.
- `InspectPolicy.standard()` requires the gate; `InspectPolicy.for_tests()`
  disables it and is only for binaries whose host is already trusted (the
  MCP server still requires `SWEAT_MCP_EXEC=1` before it runs such a test
  binary). Never ship `for_tests()` in an MCP-driven app.
- Path policy under `SWEAT_MCP_ROOT` and the read-only tool hiding remain
  the MCP server's job: `save_json` writes the path the host program passes,
  like the gallery harness's `atomic_write` exports.

## Events: sanitized, causality-ordered

One `InspectEvent` per applied input (`click`, `pointer_move`, `key`,
`text_input`, `wheel`, `resize`, `advance`, `focus`, `action`, `frame`,
`note`). Events recorded since the previous frame attach to the frame they
produce — the same order `runner.run_script` applies steps. Clicked action
tokens dispatched after a presentation are queued onto the *next* frame,
each initial dispatch appears as a `note("initial")` marker, and timer
deliveries inside a tick as a single `note("timer")` (message values are
opaque to the recorder). A step the runner rejects (e.g. a resize) is not
recorded. Sanitization (`sanitize_event`):

- non-finite coordinates/deltas become `0.0`;
- `text_input` is redacted wholesale by default (see below) and stores
  **no length** — a redacted event is the constant `"<redacted>"`;
- `key` events carry a `redacted` flag: printable character codes
  (32–126, where the code *is* the character) are stored as
  `code: 0, redacted: true` whenever `policy.redact_key_codes` is on, and
  the recorder additionally redacts **every** key code while the focused
  node of the last recorded frame is sensitive (modifiers are kept;
  control/navigation codes such as Tab/Backspace/Enter otherwise stay
  visible);
- `note` names are control-cleaned and capped at 48 bytes;
- text/names are control-cleaned and byte-capped without splitting UTF-8;
  invalid UTF-8 input becomes `"<invalid-utf8>"`.

`event_from_step` maps a runner `ScriptStep` onto this form (the runner has
no text-entry step; hosts that synthesize typed text call `record_event`
with `text_input` directly). Event equality for divergence is equality of
the canonical `inspect_event_json` text.

## Redaction

Applied when a frame is recorded, before anything is stored or exported:

- Labels are replaced wholesale with `"<redacted>"` when the element key is
  in `policy.sensitive_keys`, or when the role or label contains any
  `policy.sensitive_terms` entry (case-insensitive substring; defaults:
  `password`, `passwd`, `secret`, `token`, `api_key`, `apikey`, `pin`).
  An empty label stays empty.
- `text_input` event text is `"<redacted>"` unless the host explicitly sets
  `redact_text_input = false` (then it is only cleaned/truncated).
- Key codes: printable codes are redacted by `sanitize_event` when
  `redact_key_codes` is on, and all key codes are redacted while a
  sensitive node is focused (see Events).
- Pixel evidence is **hard-blocked when any node in the frame is
  sensitive** (`snapshot_has_sensitive`, the same key/role/label rule):
  no raw bytes and no hash, regardless of `include_pixels`/`store_pixels`
  (`pixels_blocked_for_snapshot` enforces it for manually captured
  summaries; `record_frame_app` skips the GPU copy entirely).
- Everything else is control-cleaned (tab/newline/CR → space, other C0/DEL
  dropped) and truncated to `max_label_len` / `max_text_len` bytes on a
  UTF-8 boundary.

Redaction is a denylist heuristic, **not a security boundary**: secrets that
match no term, live in keys/roles/bounds, or are split across fields remain
visible. Do not put secrets in labels. Consequences are by design:
redacted content compares equal during divergence (a changed password, its
length, or its keystrokes are not pixel/event divergences), and the stored
snapshot can differ from the tree the audit/layout judged — both are
computed on the *original* snapshot, so e.g. a missing label or a
non-finite bound is still reported even though the export shows
`<redacted>` placeholders and finite bounds.

## Frames, audits, layout, pixels

`FrameRecord` holds `events`, the sanitized `snapshot` (redacted labels,
non-finite bound components replaced with `0.0`), the pre-redaction
`audit` (`sweat_ui.semantics` `audit_snapshot`) and `layout` report
computed on the original snapshot, `focused`, viewport size and a
`PixelSummary`.

Layout inspection (`inspect_snapshot_layout` / `inspect_tree_layout` /
`frame.layout_report()`) works over the snapshot bounds:

| Code | Constant | Severity | Meaning |
|---:|---|---|---|
| 1 | `LAYOUT_NON_FINITE` | error | NaN/∞ coordinate or size |
| 2 | `LAYOUT_NEGATIVE_SIZE` | error | negative width or height |
| 3 | `LAYOUT_ZERO_SIZE` | warning | zero width or height |
| 4 | `LAYOUT_OUT_OF_VIEWPORT` | warning | bounds extend past a positive viewport (skipped when either viewport dimension is ≤ 0) |
| 5 | `LAYOUT_FOCUS_OVERLAP` | warning | two focusable, enabled, positive-size nodes overlap (`key`, `related`) |

Pixels are opt-in (`policy.include_pixels`): each presented frame's GPU
buffer is copied once and reduced to dimensions, byte length and an
FNV-1a hash (`PixelSummary.hash`, dimensions mixed in). Raw RGBA bytes are
retained only when `store_pixels` is also set; surfaces larger than
`max_pixel_bytes` (default 16 MiB) record dimensions only
(`captured == false`). **When any node in the frame is sensitive, pixel
evidence is blocked outright — `captured`/`stored` false, hash 0, no
bytes — regardless of both flags** (a hash of secret pixels is itself an
oracle); dimensions are kept. `pixel_diff_count` / `first_pixel_diff`
compare stored summaries (`-1` when incomparable, including blocked
frames). The hash is a change detector, not a cryptographic digest.

Bounds/caps: `max_frames`, `max_events`, `max_nodes_per_frame` (0 =
unbounded) drop excess input and set `truncated`/`dropped_*` counters on
the recording; a node-capped frame keeps the full-original audit but stores
a truncated snapshot. Events still pending at `finish` are counted in
`pending_events`, not attached.

## First divergence

`first_divergence(older, newer)` walks the common frame prefix and reports
the earliest difference; within a frame the check order is events → focus →
semantic snapshot (`diff_snapshots`) → audit → layout → pixels, so causes
win over effects. Kinds: `DIVERGE_FRAME_COUNT` (1), `DIVERGE_EVENT` (2),
`DIVERGE_FOCUS` (3, `key` = newer focused key), `DIVERGE_SEMANTIC` (4,
`key`/`diff`/`detail` from the stable-key diff), `DIVERGE_AUDIT` (5),
`DIVERGE_LAYOUT` (6), `DIVERGE_PIXEL` (7, with `pixel_diff_bytes`).
`frames_compared` is the common prefix length; `recordings_equal` is the
boolean shortcut.

## Recording JSON

`ScenarioRecording.to_json()` emits
`{"format":"sweat-ui-scenario","version":1,"name":…,"gated":…,"frames":[…]}`.
Recorder-produced JSON is always strict JSON: exported snapshot bounds
and viewport/layout numbers are finite (non-finite components become
`0.0` in the sanitized copy), strings are control-cleaned with invalid
UTF-8 replaced, and events store finite numbers only. The audit and
layout report in the same frame still flag the original non-finite
values. There is no recording loader in this module: divergence compares
in-memory recordings, and exports are for artifacts, debugging and
external tooling.

## Limits

- Message values are opaque: initial dispatches are `note("initial")`
  markers, timer deliveries a single `note("timer")`, and clicked tokens
  are `action(token)` numbers; typed text only enters via host-supplied
  `text_input` events (no IME synthesis). `Cmds.focus` requests are
  visible only through the resulting frame's focused key/snapshot.
- The recorded loop mirrors `run_script`'s tick *points*; timer semantics
  themselves live solely in `runner.advance`/`Work`. If `run_script`
  gains new tick points, this mirror must be updated to match.
- Audits are O(n²) and layout overlap is O(n²): this is test/inspector
  tooling, not per-frame production work. Pixel capture costs one
  full-frame copy and an O(bytes) hash per frame (skipped entirely on
  sensitive frames).
- One window, CPU renderer: `run_and_record_headless` reuses the runner's
  headless `UiApp`; native presentation and GPU backends are unchanged and
  out of scope here.
- Redaction is denylist-based (see above) and pixel hashes are FNV-1a.

## Tests

```bash
python3 tests/test_ui_inspect.py --compiler ./build/sweat-stage2
```

The test builds a consumer package depending on `sweat_ui`, exercises the
pure recorder (redaction incl. key codes and sensitive-focus layer,
length-free text events, pixel hard-blocking, hostile non-finite bounds
with strict-JSON output, truncation, bounds, layout, all divergence
kinds), real recorded headless runs of a settings-shaped app (sensitive
note blocks pixels, clean note captures hashes, deterministic replay), a
timer scenario through `step_advance`/`Cmds.after` on the shared
Work/advance path, service-command rejection, the gated path with and
without `SWEAT_MCP_EXEC=1`, and `save_json` under no-env / `EXEC=1` /
`EXEC=1`+`READ_ONLY=1` — natively, in `--release`, and under
`qemu-aarch64-static` when available.
