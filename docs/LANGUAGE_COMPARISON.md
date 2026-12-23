# Sweat 1.1.7: ideas from Blood, Odin, Goose, WasmShake and Rune

**Source review: 22 December 2026.** This page records the changes that
passed local tests, the limits of each implementation and one rejected
compiler experiment. The original acceptance criteria follow the results.
A follow-up section below assesses SWT-059 through SWT-095 against what
is in this tree.

| Language | Source reviewed | Most useful idea for Sweat |
|---|---|---|
| [Blood 0.0.19][blood] | First public pre-alpha source | Give tests control over services and scheduling. Give tools explicit reasons for a result. |
| [Odin][odin] | Compiler and library | Make storage capacity, layout and allocation cost visible to the programmer. |
| [Goose][goose] | Specification and native code generator | Preserve facts about which storage a reference or index belongs to and where a result is constructed. |
| [WasmShake][shake] | Odin implementation | Let the host select the functions it will call. |

This is a source review. The projects' benchmark numbers use different
machines, inputs and safety settings. The [earlier CLI comparisons](BLOOD_COMPARISON.md#command-line-tools)
measure specific tools. They do not compare the three compilers.

## In the 1.1.7 tree

| ID | Change | Verification and scope |
|---|---|---|
| SWT-041 · Goose | [Locate residual subscript checks](PERFORMANCE.md) with `--opt-notes`. `sweat_bit_audit` counts them separately from optimization decisions. | [Emitter tests](../tests/test_opt_verify.py) compare noted and ordinary binaries. [MCP tests](../tests/test_agent_mcp.py) include 430 checks, a truncated stream and a malformed final record. Coverage is limited to emitted built-in list and array subscript branches on Linux x86-64 and AArch64. |
| SWT-042 · Odin | [FixedStack](COLLECTIONS.md#store-a-bounded-stack-inline) uses `FixedStack[[T; N]]` for inline storage. `push_or_return` returns a refused value; `try_push` drops it. | [Tests](../tests/test_fixed_stack.py) exercise capacity zero, refusal, ownership transfer, cleanup and a zero-allocation limit. The elements themselves can allocate. |
| SWT-043 · Blood | [Impact queries](../tools/sweat-mcp/README.md#code-inspection) report `matched`, `truncated` and `complete` to CLI and MCP clients. | [Tests](../tests/test_query_impact.py) distinguish an unknown name from a complete result, exercise cycles, and check the first omitted row. Completeness covers the indexed call graph of the checked program. |
| SWT-044 · Blood | [Replay storage failures](STORAGE_REPLAY.md) and capture [environment and console operations](PROCESS_CAPS.md). | Tests restart at each step of durable replacement and a single-page rollback journal. Linux syscall faults cover real replacement. The journal model uses a simulated filesystem. |
| SWT-045 · Blood | [Property testing](../packages/property/README.md) records choices and shrinks failing inputs. | [CLI and MCP tests](../tests/test_property.py) reproduce a pagination failure with one row. Test and generator identities must match. |
| SWT-046 · Blood | `SWEAT_CACHE_TRACE=1` explains [affected tests](DEVELOPMENT_WORKFLOWS.md) on stderr. | [Tests](../tests/test_affected_reasons.py) cover changed definitions and conservative fallbacks. External data still requires a full run. |
| SWT-047 · Goose and Blood | [Reuse a length guard](PERFORMANCE.md) for the same buffer and unsigned index. | [Native tests](../tests/test_guarded_index.py) compare optimized execution and traps with checked code. Facts stay within one function. Uncertain aliases keep the checks. |
| SWT-070/071 · Goose | [Explain retained subscript checks](PERFORMANCE.md) with `--opt-notes` `guard-proof` notes naming buffer, index, guard and invalidation reason; fixed-length and `&&` guards behave identically on both native emitters, and a proven bound crosses a direct read-only helper call unless a guard conjunct mutates the buffer or index. | Native tests compare both emitters against `--no-opt` on shortened buffers, false guards and the first failing read, verify helper assembly, and retain the check through unknown calls, callbacks, mutation (including a mutating guard conjunct) and mismatched arguments. Proofs are optimized-code only and read-only; see the follow-up table below. |
| SWT-048 · Odin and Blood | Linux CLI and MCP [memory budgets](TEST_ALLOCATIONS.md) distinguish cumulative requests, peak capacity and runtime list copies. | [Tests](../tests/test_allocation_reports.py) cover exact limits and unavailable reports. Sanitized runs omit peak and copy totals. |
| SWT-049 · All three languages | [Evidence reports](EVIDENCE.md) bind typed claims to the named compiler, inputs and binary. | [Checker tests](../tests/test_evidence.py) reject stale and malformed reports. The author remains responsible for claims and for listing all inputs. |
| SWT-050 · Goose | [Construct fixed-size results in the caller's buffer](FRESH_RESULTS.md). | [Tests](../tests/test_fresh_results.py) count bulk copies and compare branches, direct calls, aliasing, drops, early exits and traps on both Linux targets. |
| SWT-051 · Odin and Goose | [Scoped parser scratch](SCOPED_SCRATCH.md) uses a bounded arena and checked tokens. | [Tests](../tests/test_scoped_scratch.py) reject borrowed handle escapes, stale and foreign tokens. A token can outlive its owner; it retains only an identity and offsets. |
| SWT-052 · Odin | [FixedDeque](COLLECTIONS.md) stores a bounded queue inline. | [Tests](../tests/test_fixed_deque.py) distinguish whole-batch refusal from prefix insertion, and cover wraparound and resource drops. |
| SWT-054 · Blood | [Virtual time](../packages/simulation/VIRTUAL_TIME.md) replays cooperative tasks. | A 10 ms timer beats a 40 ms timer in 300 schedules. Both tasks clean up once. The model requires the same task order and rejects blocking I/O. |
| SWT-055 · Blood | [Progress and history checks](../packages/simulation/PROGRESS.md) identify starvation and impossible FIFO histories. | [Tests](../tests/test_progress_history.py) distinguish exhaustive search, reached bounds, sampling and unreachable conditions. |
| SWT-056 · Goose | Validate [compact links](COMPACT_LINKS.md) in immutable compiler baselines. | [Corruption tests](../tests/test_compact_links.py) include valid checksums and cross-image reuse. A rejected baseline triggers a full check. |
| SWT-057 · Blood | [Review native dependencies](DEPENDENCY_AUDIT.md) against explicit grants. | [Tests](../tests/test_native_permissions.py) cover transitive sources, objects, callbacks and registry releases. A token scan can overreport and cannot enforce linker arguments. |
| SWT-058 · WasmShake | [Select WebAssembly exports](WASM_EXPORTS.md) before code emission. | [Tests](../tests/test_wasm_exports.py) preserve calls, closures, traps, memory and WASI entry points. Five exports reduced to two cut one release fixture from 10,781 to 4,558 bytes and removed both WASI imports. |

## SWT-059 to SWT-095 in this tree

The table below records only what is present in this tree, with the
named test for each item. Platform evidence is stated per row: a
cross-build that was not run, a QEMU run and a native host run are
different claims and are not conflated.

| ID | Implemented in this tree | Caveats |
|---|---|---|
| SWT-059 · Blood | [Service fixture](../packages/simulation/SERVICE_TESTING.md): one deterministic fake each for clock, file, environment, console and network, installed in a single `handle`; missing/cyclic dependencies rejected before start; failed setup and `teardown()` release started services once in reverse order; one service can be reseeded, or the clock replaced alone via `clone_with_clock`. | [Tests](../tests/test_simulation_services.py) run the inline suite (including two fixtures interleaved on two real threads) and an independent consumer package natively and under QEMU AArch64 when available. Setup order is the fixture's canonical order, not caller-chosen. |
| SWT-060 · Blood | [Replayable test reports](../packages/property/README.md): a bounded `swtr1:` token records the test identity, generator id, seed, picks and schedule fingerprint for CLI `sweat test --replay` and MCP `sweat_test`. | [Tests](../tests/test_replay_report.py) cover a 7,859-byte token through both interfaces. The runner rejects reordered or missing tests before launch. The property checks generator identity and bounds in the fresh process. `--list` runs no tests. Replay requires `run_or_replay_with` in a single package and excludes affected, coverage, race, sanitize, stress and fuzz modes. The checksum detects edits without authenticating the token. |
| SWT-061 · Blood | Bounded [replay transport](../packages/simulation/SERVICE_TESTING.md): scripted connect, partial read/write, timeout, disconnect and cancellation over a virtual clock, with close counted at most once and a retry rule that never duplicates a partially accepted non-idempotent write. | [Tests](../tests/test_simulation_services.py) replay a split response with timeout and retry with no socket or wall-clock sleep, and compare against the separate real-socket `loopback_exchange` helper. The fake does not prove behavior of a live peer. |
| SWT-062 · Blood | CAS register and bounded key/value [history checkers](../packages/simulation/PROGRESS.md) with the same status taxonomy as the FIFO checker. | Two successful claims on one version are rejected; valid overlap is accepted. JSON distinguishes exhaustive, bound-reached and sampled results; sampled evidence is labelled as such and does not complete a proof. [Tests](../tests/test_simulation_services.py). |
| SWT-063 · Blood | [Permission explanations and link receipts](DEPENDENCY_AUDIT.md#permission-explanations-and-final-link-receipts-swt-063): each native finding reports call site, enclosing function, required and textually declared effects, dependency chain and dynamic-load resolution; `--link-receipt` records final linker inputs with SHA-512 hashes and the audit checks them against declared objects and grants. Every dynamic use in a file must name a literal for a `dynlib` finding to resolve, receipt paths are contained to the audited root, and a receipt path that would clobber the output, a source or an input by alias is refused. | [Tests](../tests/test_link_receipts.py) and the [native-permission tests](../tests/test_native_permissions.py) cover newly linked objects, missing or mismatched receipts, unresolved dynamic loads, escaping receipt paths and clobber aliases, in CLI and MCP. Detection is a conservative token scan (it can over-report and cannot prove reachability), `declared_effects` is textual, unchecked `-l`/`-L`/`-Wl,` flag rows can never make a receipt `ok`, receipts cover the single-package `cc` link path on x86_64-linux, and evidence is explicitly not authentication. |
| SWT-064 · Blood | Scoped per-operation budgets in `std.rt` (`alloc_scope_begin`/`alloc_scope_end`/`alloc_scope_copies`/`alloc_scope_allocs`, see [memory budgets](TEST_ALLOCATIONS.md)): warm startup outside the scope, then budget one warmed operation; worker work joined inside the scope is charged once to that operation. | [Tests](../tests/test_alloc_sites.py) cover exact and crossed alloc-byte and copy-byte limits, reported kind, limit, current and source site, and unavailability outside metering. One scope may be active at a time per test process; a scope is available only while test metering is on and returns 0 otherwise, so ordinary programs measure nothing. |
| SWT-065 · Blood/Odin | Opt-in source-site attribution with `--report-alloc-sites` (Linux; see [memory budgets](TEST_ALLOCATIONS.md)): requested bytes, list copies and live capacity split by tagged `heap_alloc` and list push/reserve/extend call sites, with a bounded site table and an explicit unknown bucket. | [Tests](../tests/test_alloc_sites.py) cover separation by site, reconciliation with per-test totals, truncation into the unknown bucket and worker charging. At most 63 distinct user sites are registered per test binary and live capacity is reconstructed from a bounded pointer map with an overflow counter; on AArch64, site loads after the first thread spawn report the unknown bucket instead of risking another thread's site. Test instrumentation output can be forged, so run trusted tests only. |
| SWT-066 · Odin | `FixedList[[T; N]]` ([collections](COLLECTIONS.md#store-a-bounded-indexed-list-inline)): bounded indexed inline list; refused insertion returns the original value, `try_` forms drop it. | [Tests](../tests/test_fixed_list.py) cover capacities 0, 1 and N, ordered removal and resource drops with zero container allocations. Stored elements may allocate themselves; front removal shifts in O(n). |
| SWT-067 · Odin | `EnumSet[E, [U64; W]]` ([collections](COLLECTIONS.md#track-enum-variants-in-a-set)): enum-indexed bit set, deterministic ascending iteration across words. | [Tests](../tests/test_enum_set.py) cover cross-enum type rejection, sparse tags kept outside the set by caller-supplied ordinals, and `from_words` rejecting unknown bits. Reflection supplies the variant count, not tag values, so each enum supplies its own `EnumOrdinal` match; a word array too small for the variant count panics at construction. |
| SWT-068 · Odin | Move-only payloads in the existing [pool](../packages/pool/README.md#move-only-payloads): `insert_or_return`, `take`/`restore_or_return` scoped access, generation-checked handles. | [Tests](../tests/test_pool_move_only.py) cover cross-pool, stale, recycled and exhausted handles and exactly-once drops. Reading by value (`get`) is a compile error for move-only payloads; the plain `insert` still drops its item on refusal, unlike `insert_or_return`. |
| SWT-069 · Odin | Cancellable deadline queue ([pool deadlines](../packages/pool/README.md#cancellable-deadlines)): stable FIFO order at equal deadlines, generation-checked tickets, bounded cancelled storage. | Inline tests in `deadlines.swt` compare 10,000 seeded insert/cancel/reschedule operations with a sorted reference and reject counter exhaustion. The heap retains at most twice capacity in entries and rebuilds in linear time; there is no hard real-time guarantee. |
| SWT-070 and SWT-071 · Goose | [Guard-proof explanations and helper bounds](PERFORMANCE.md#optimizer-evidence): `--opt-notes` reports each guarded-subscript decision with buffer, index, guard and invalidation reason; fixed-length (`#arr`, `arr.len()`, literal length no larger than the fixed length), `&&` and stable-index `while` guards elide identically on both Linux emitters, and a proven bound crosses a direct call to a private read-only helper when every direct call site passes the guarded actuals. | [Tests](../tests/test_guarded_index.py) compare both emitters against `--no-opt`, pin shortened-buffer and false-guard traps at the subscript line, verify helper assembly, and retain the check through unknown calls, callbacks, mutation including a guard conjunct that mutates the buffer or index, and mismatched arguments. Optimized code only (`--no-opt` always retains), reads only, and narrow: an inlined helper copy does not inherit the call-site proof, counted loops that increment the index keep their checks, and a direct read after an early-exit guard keeps its check. |
| SWT-072 · Goose | Checked disjoint subranges as scoped `std.core` APIs: `ranges_disjoint` and `with_disjoint_mut` (copy both ranges in, run one callback on the copies, write back only if both lengths are unchanged), plus the zero-copy pair form `with_disjoint_pair` (a masked `DisjointPair` passed to a pure trait callback; no element copies and no allocation when the owner is uniquely held, one copy-on-write spine copy when another binding shares it). | This is **not** two simultaneous `inout` borrows — the checker still rejects those (E1040). The copy form's escaped slice is a snapshot, not an alias; the pair form exposes no owned pair value in callback code, and forging, extracting, storing or substituting a pair is a compile-time rejection. [Tests](../tests/test_disjoint_mut.py) cover adjacent/empty and overlapping ranges, overflow ends, once-only endpoint evaluation, length-changing callbacks, and pair-scope aliasing and escape rejections. |
| SWT-073 · Goose | [Nested fixed-size fresh results](FRESH_RESULTS.md) constructed directly in the caller's buffer, extending SWT-050 from scalar elements to nested drop-free aggregate literals. | [Tests](../tests/test_fresh_results.py) compare `--no-opt` and `--release` output and copy counts on both Linux targets. Calls, borrows, `ref`/`inout`/box reads, slices, drop types, enums, `fails` and contract returns at any depth keep the ordinary temporary lowering; WebAssembly and the Windows/macOS emitters do not use the plan. |
| SWT-074 · Goose | [Parallel map](PARALLEL_MAP.md) returns one result per index in order. Optimized direct calls can distribute independent, trap-free calculations across workers. | [Tests](../tests/test_parallel_map.py) compare tails, results and the first trap on both Linux targets. Unknown bodies stay serial. For annotated loops, see [SWT-102 and SWT-103](#additional-117-integrations). |
| SWT-075 and SWT-076 · Blood | One bounded ordered [event router](../packages/sweat-ui/ROUTER.md) for native and scripted input: modifiers, repeat, committed-text dedup against its key-down, pointer capture cancellation, modal focus scopes and scoped shortcut precedence; overflow is reported explicitly. | [Tests](../tests/test_ui_router.py) cover queue order, exactly-once delivery, Shift-Tab, capture cancellation and modal confinement natively and under QEMU AArch64 when available. Win32/Cocoa extraction is compile-verified only; `GuiWindow.poll_event` on Linux remains a headless stub (a separate Wayland desktop window feeds the router, below). |
| SWT-077 and SWT-081 · Blood | [Bounded editors](../packages/sweat-ui/EDIT.md): single-line [field](../packages/sweat-ui/EDIT.md) with grapheme-safe selection, word movement, bounded undo/redo and clipboard payloads, secret masking, and multi-line documents shared by several views with independent scroll and stale-edit rejection. | Inline package tests (run with `sweat test packages/sweat-ui`) exercise combining marks and emoji, paste as one undo step and rejection without mutation; [settings tests](../tests/test_ui_settings.py) drive the composed app. Clipboard access stays with the host caller, secret `wipe()` is best-effort (shared buffers and host clipboard are out of reach), and `view_visible_range` is O(1) only when the caller renders the visible range. |
| SWT-078 · Blood | IME composition and committed text have separate state. Adapters include Wayland text-input-v3, opt-in [Windows IMM32](../packages/sweat-ui/WINDOWS_IME.md) and [Cocoa `NSTextInputClient`](../packages/sweat-ui/tests/cocoa_ime_smoke/README.md). | [Wire tests](../tests/test_ui_wayland_wire.py) check the protocol against its XML. [Live Fcitx5 tests](../tests/test_ui_live_ime.py) on Sway verify Hangul, Pinyin and Mozc preedit and single commits, Escape cancellation and focus changes. Windows and Cocoa smoke tests inject events. Live Windows/macOS IME sessions remain unverified; Windows TSF is unsupported. |
| SWT-079 and SWT-080 · Blood | One measured [text layout](../packages/sweat-ui/TEXT.md) shared by shaping, wrapping, caret geometry, hit testing and drawing, with UAX #9 bidi levels/order and UAX #14 line breaks; logical order is retained for copy and search and both caret affinities are reported at direction boundaries. The HarfBuzz shaper is caller-owned and borrowed per layout (`layout_with_shaper`); engines stay copyable. | Inline fixtures in `sweat_ui.text`, [text tests](../tests/test_sweat_ui.py) and [HarfBuzz differential tests](../tests/test_ui_text.py) pin wrapping, CRLF, CJK breaks, Hebrew/English/Arabic-number bidi and hit-test round-trips. Pure measurement is flagged, not hidden: Arabic joining beyond lam–alef forms, Indic reordering/conjuncts, GSUB ligatures and color emoji need the opt-in HarfBuzz path (`--features harfbuzz --link-c`; a stub otherwise, and glyf-only rasterization still cannot draw color emoji). Bracket pairing (N0) is skipped, isolates are simplified, some UAX #14 rules are approximated, South Asian scripts have no dictionary breaking, and the legacy `TextInputState` caret still uses prefix measurement. |
| SWT-082 and SWT-083 · Blood | Extended [semantic nodes and assistive-action routing](../packages/sweat-ui/ACCESSIBILITY.md): name/description, value, checked/selected/expanded state, range, relations and announcements, with actions resolved by window, key and generation through the same typed messages as keyboard input. | [Tests](../tests/test_ui_accessibility.py) cover invalid relations, secret redaction, one change per transition and rejection of stale, disabled or modal-blocked targets, natively and under QEMU AArch64 when available. Relations are single-target except `controls`, there is no expand/collapse action, `step` is not snapped on set-value, and hidden/modal resolution uses metadata and ancestry rather than paint order or clipping. |
| SWT-084 · Blood | The zero-libc [AT-SPI2 provider](../packages/sweat-ui/ATSPI.md) exports Cache v2 objects and queues generation-checked requests. Settings rechecks each request before dispatch. Reopening a dialog retires its old control paths. | [Private-bus tests](../tests/test_ui_atspi.py) cover registration, actions, stale objects and no-bus behavior. [Real Orca](../tests/test_ui_orca.py) and an independent libatspi registry walk verified initial focus, dialog activation, editor speech and the spoken save result via a silent Speech Dispatcher driver. Registryd's aggregate cache was empty; clients use each application's cache. Text uses ASCII word boundaries and approximate character extents. Window offsets come from the host, which also pumps the bounded request queue. |
| SWT-085 · Blood/Odin | Pure UIA and NSAccessibility adapters over the validated snapshot ([platform accessibility](../packages/sweat-ui/PLATFORM_ACCESSIBILITY.md)), an opt-in native Windows UIA COM bridge ([UIA windows](../packages/sweat-ui/UIA_WINDOWS.md), `--features uia-native` on `windows-x64`) and an opt-in native macOS bridge ([ax_native](../packages/sweat-ui/PLATFORM_AX_NATIVE.md)) because the pure layer cannot register host objects. | **Partial; settings flow under a live screen reader on a native host is not claimed.** [Pure-adapter tests](../tests/test_ui_platform_a11y.py) run natively, in `--release` and under QEMU; the Windows bridge's model layer is tested on Linux with `windows-x64` cross-builds compile-verified ([UIA tests](../tests/test_ui_uia_native.py), [Windows smoke cross-build](../tests/test_ui_uia_windows_smoke.py)), and the macOS bridge cross-compiles for `macos-aarch64` ([AX tests](../tests/test_ui_ax_native.py)) — neither cross-build is presented here as a Mac or Windows run, and no Narrator or VoiceOver session is claimed. The pure AX `register_native()` returns unavailable on every host and the legacy UIA no-HWND form likewise; native registration needs the featured, HWND/main-thread entry points. Both native bridges expose unsafe pointer APIs, so consumers that forbid `unsafe` cannot import the native macOS module. Caller supplies window origin/scale; roles are approximations where a platform has no exact equivalent, and some macOS selector and notification spellings are unverified and degrade silently. |
| SWT-086 and SWT-091 · Blood | [Scoped themes and composable controls](../packages/sweat-ui/CONTROLS.md): text scaling, high-contrast palettes audited pair-by-pair against WCAG AA, visible focus and reduced motion; checkbox, radio, segmented, slider, select, tabs, menu, tooltip and dialog components with keyboard scripts and semantic rows. | [Tests](../tests/test_ui_controls.py) cover the 200% dialog layout, keyboard reachability at 200% in a 640×400 window and disabled cases. A scoped theme receives preference *values from the caller* — it does not query the OS. The application must route arrow keys to the focused control, legacy widgets keep a fixed 14px font, some controls reserve ID ranges (`base_id+1+i`, `+1000`, `+5000`), and below 400px window height at 200% the non-modal gallery page itself may not fit (its dialog guarantee is independent). |
| SWT-087 and SWT-090 · Odin/Blood | [Keyed reconciliation and shared layout geometry](../packages/sweat-ui/LAYOUT.md): duplicate keys fail before publication, focus/edit/scroll state follows the key, one computed layout serves paint, hit testing and accessibility; equal-share grid tracks and variable-height virtual rows with stable anchoring. | [Tests](../tests/test_ui_layout.py) filter/reorder rows while editing, expire removed handlers and check offscreen-row access. Grid has no named templates, spans or fractional tracks; reconciliation publishes whole flat trees (no recursive subtree diffing); `LayoutTree.hit_test` resolves overlaps by reverse creation order, not `InputState` z-indices; non-positive measured row heights fall back to the estimate. |
| SWT-088 and SWT-089 · Blood | Typed focus, timer and service commands with revocable replies ([runner work](../packages/sweat-ui/RUNNER.md#focus-timers-and-asynchronous-work), `Work[Msg]`, fake script time), and [multiple windows](../packages/sweat-ui/WINDOWS.md) with independent scale, focus, queues and close policies, where fullscreen is a request and the host's answer is reported separately. | [Runner tests](../tests/test_ui_runner.py) and [window tests](../tests/test_ui_windows.py) cover focus-after-update, cancelled searches discarding late replies, exactly-once cleanup, close/reopen rejecting old events and sibling isolation, including AArch64 replay under QEMU when available. The host owns cancellation and cleanup of external I/O it starts, convenience loops reject unhandled service requests, models move by value, and the windows module is bookkeeping/scheduling only — it opens no OS surfaces (the separate Linux Wayland desktop window is below). |
| SWT-092 · Blood | Headless [scenario recorder and layout inspector](../packages/sweat-ui/INSPECT.md): sanitized events, model revision, focus, semantic diff and optional pixel hashes, reporting the first divergent step and key. | [Tests](../tests/test_ui_inspect.py) plant a clipped label and a focus leak and check redaction, deterministic replay and the `SWEAT_MCP_EXEC` gate, natively, in `--release` and under QEMU when available. Redaction is a denylist heuristic, **not a security boundary**; recorded message values are opaque (initial/timer notes, clicked action tokens), audits are O(n²), and the recorder is one-window, CPU-renderer headless only. |
| SWT-093 · Blood | [Incremental layout, paint and CPU rendering](../packages/sweat-ui/CACHE.md). The settings app enables bounded frame reuse in `UiApp`, the runner and Wayland. Click routing and hit registration run every frame. | [Settings tests](../tests/test_ui_settings.py) compare 29 frames byte for byte, including IME, focus, assistive actions and retry. [Widget probes](../tests/test_ui_cache.py) cover hover, press, clipping, reordering, resizes and fonts. Sprites and fractional scissors fall back to full redraws. Layout clip derivation remains O(N). |
| SWT-094 · Blood | Opt-in renderer extensions ([renderer reports](../packages/sweat-ui/RENDERER.md)): glyph-atlas/sprite scenes, per-draw clipping, distinct rendered / handed-off / presented states, and identity- and generation-checked host receipts; renderer identity is a lazy UUID v4 assigned at first hand-off. | [Tests](../tests/test_sweat_ui_render.py) build CPU, Vulkan and DMA-BUF configurations, force loader/device failures, and reject stale or foreign receipts. Vulkan here is offscreen compute only (no window presentation, 4096×4096 cap), DMA-BUF remains quad-only with named fallbacks, fixed-point GPU geometry can shift edge texels within test tolerance, and `--link-c` backends are not zero-libc. The default build stays CPU and zero-libc. |
| SWT-095 · Blood | Zero-libc [terminal surface](../packages/sweat-ui/TERMINAL.md): cell buffer, focus, sanitized untrusted text and incremental rendering, running the same settings model at 80×24 and 40×12 without a GUI dependency. | [Tests](../tests/test_ui_terminal.py) drive a real PTY (raw-mode restore, hostile input/winsizes) plus inline cell/encoder tests: escape sequences cannot inject terminal state, wide graphemes land on legal cells and an unchanged frame writes no bytes. The tty session is Linux-only, there is no word wrap, bidi, IME or complex shaping, resize is a full repaint, and size is found by polling winsize (no SIGWINCH). |

A Linux Wayland CPU desktop window ([desktop module](../packages/sweat-ui/DESKTOP.md))
feeds the same router and text-input-v3 binding, with an isolated nested
`sway` test when installed ([desktop tests](../tests/test_sweat_ui_desktop.py)).
The client binds `wl_seat` up to v4. Editing and navigation repeat follows
`repeat_info`, with cancellation on release, focus loss and device removal.
Limits include a US evdev keymap (the
compositor keymap is not parsed, so non-US layouts and dead keys are
unsupported on the physical path), preedit/delete-surrounding batches have
no router `UiEvent` form, no touch/tablet/drag-and-drop, scale
from the first output only, and CPU `wl_shm` presentation.

The settings example supports clipboard copy, cut and paste when a text
field has focus. A late paste is discarded if the selection, focus or
document changed. [The integration test](../tests/test_ui_settings_clipboard.py)
uses independent Wayland clipboard clients.

## Additional 1.1.7 integrations

- [Rune](https://github.com/anomalyco/rune/tree/080b6271e3f0d3e15b2d7c0a718265217a6a8084)
  and [Anomaly's shared components](https://github.com/anomalyco/anomaly-rune-ui/tree/a271dfb7ae1d07f1e9ae2a03ac356359f51e52e0)
  inspired [Sweat Studio](../examples/ui-studio/README.md). Its palette,
  [shortcut recorder](../packages/sweat-ui/SHORTCUTS.md), switches,
  permission rows and timed confirmations use Sweat's own rendering and
  input APIs. [Tests](../tests/test_ui_studio.py) compare ten screens
  across native and ARM64 builds and drive the palette under Sway.

- [Linux fibers](../packages/fibers/README.md) share an epoll instance
  within each group. A task has to yield or wait for peers to run.
- [File dialogs](../packages/sweat-ui/FILE_DIALOG.md) use the Linux desktop
  portal. [Window handles](../packages/sweat-ui/NATIVE_WINDOW.md) are
  borrowed for the duration of a host call. Primary, secondary and middle
  button actions are distinct.
- [Audio queues](AUDIO_PERFORMANCE.md) separate device I/O from bounded
  sample processing. The offline suite checks sample values, allocation
  counts, overrun and underrun handling. A separate [Linux guest test](../tests/test_audio_pcm_guest.py)
  exercises ALSA playback and capture using `snd-aloop`. Physical audio
  devices and latency remain unverified.
- The [Windows SDK](DESKTOP.md#windows-x64) includes prebuilt executables.
  CI extracts the ZIP, verifies each command against the original build
  and runs the native SDK tests.
- SWT-102 and SWT-103: Goose's [parallel loops](https://aardappel.github.io/goose/docs/parallel_loops.html)
  inspired `simd for`, `par for` and `par simd for`. Sweat checks
  [independence](LOOP_INDEPENDENCE.md) first. [Native dispatch](PAR_FOR.md)
  accelerates eligible `F32` fixed-array loops on Linux x86-64. The
  [browser playground](../tests/test_playground.py) checks independence
  and executes the scalar WebAssembly fallback. A read from the output
  array inside the annotated loop fails with `E0661`.
- [HTTP/3 QPACK measurements](HTTP3.md#loopback-measurements) include
  instruction bytes, retained memory and round-trip times under loss.
  Repeated headers benefited from dynamic mode; changing headers cost
  more. The default stays static.

## Experiment excluded from 1.1.7

**SWT-053.** Moving method names into a separate column preserved compiler
and trait outputs. Full builds took 2.880 s versus 2.856 s with the existing
table; repeated edits took 0.102 s versus 0.104 s, and checks took 1.602 s
versus 1.572 s. These measurements showed no consistent gain. Sweat retains
the existing layout.

## Original acceptance criteria

1. **SWT-044 · Replay storage failures (Blood).** Extend the existing
   [`std.caps` handlers](../compiler/src/stdlib_caps.swt) with typed file,
   directory, environment and output operations. Model data writes, file
   sync, publication and directory sync separately, following Blood's
   [test layers][layers] and [simulated file system][simfs]. Start with
   Sweat's durable replacement and SQLite rollback journal. **Keep if:**
   injecting a short write, disk-full error or simulated restart at every
   step reproduces the same trace and an allowed recovered state. Confirm
   the model against real Linux failure tests, including errors after rename.
2. **SWT-045 · Generate typed test cases and shrink failures (Blood).**
   Let ordinary tests draw bounded integers, enum variants and sequences.
   Reuse [byte fuzzing](FUZZING.md) and [simulation replay](../packages/simulation/README.md)
   with a versioned record of choices, inspired by Blood's [shrinker][shrink].
   **Keep if:** a planted pagination error shrinks to one row; a generated
   operation sequence replays the same failing assertion through CLI and MCP.
   Reject a replay against a different test or incompatible generator.
3. **SWT-046 · Explain affected tests (Blood).** Record which definition,
   contract, trait choice or missing name influenced a test. Report the
   reason beside each selection, as in Blood's [test reports][receipt] and
   [dependency tests][cutoff]. **Keep if:** adding a previously absent
   overload, changing a generic constraint or removing an import produces
   the same failures as a clean run. Fall back to a full check on missing
   edges, corrupt data or untracked inputs. Never reuse a failed verdict.
4. **SWT-047 · Validate an index once for a specific buffer (Goose + Blood).**
   Combine [index and end-bound types][index] with [call-site checks][pre]
   and Sweat's [contract verifier](DEVELOPMENT_WORKFLOWS.md#check-public-contracts).
   Start with fixed arrays and immutable borrows. Carry the owner, length
   and valid range through direct calls. **Keep if:** a graph walk loses
   redundant checks, while equal-length buffers cannot exchange indices;
   replacement, shortening, overflow and uncertain aliases retain the check.
   Test both Linux emitters against scalar code, including the first trap.
5. **SWT-048 · Measure bytes and copies per test (Odin + Blood).** Extend
   [allocation counts](TEST_ALLOCATIONS.md) with peak live bytes and bytes
   copied during buffer growth, drawing on Odin's [tracking allocator][track]
   and Blood's [budgets][budgets]. **Keep if:** equal allocation counts
   with different peak sizes or copy costs can fail different budgets.
   Include cleanup and worker activity, identify unmeasured paths, and
   keep instrumentation out of ordinary release binaries.

## Larger experiments and their acceptance criteria

| ID | What to try | First decision test |
|---|---|---|
| SWT-049 · All three | **Tie evidence to the executable.** Combine [Blood's output identity][link], [Goose's check reporting][checks] and [Odin's allocation data][track]. Label each property as statically proved, measured on a named run, refuted or unknown. | Rebuild the same source for a different target, change a linked input, swap the output or truncate a report. An independent checker must refuse stale evidence. A zero-allocation test run can establish only what happened on that run. |
| SWT-051 · Odin + Goose | **Scoped scratch storage.** Build on `std.arena`, [rollback allocation][rollback] and [root tracking][roots] for short-lived parser buffers. | Reject escaped views through closures, tasks, handlers and return values. Reclaim on every exit. Compare peak memory and build time on a large workspace. |
| SWT-052 · Odin | **Inline bounded deque.** Apply the [fixed-capacity rules][fixed] to the growable `Deque` API. Specify whole-batch refusal separately from partial append. | At capacities 0, 1 and a non-power of two, wrap repeatedly, preserve order and return rejected resources. Require no container allocations and exactly one drop per owned value. |
| SWT-053 · Odin + Blood | **Opt-in columns for data scanned one field at a time.** Prototype [Odin-style columns][soa] on one compiler table; Blood also [derives column storage][budgets]. Keep public layouts stable. | Compare with Sweat's existing segmented tables. Keep only a measured win on full builds and repeated edits, with identical outputs, valid borrows and no partial row after failure. |
| SWT-054 · Blood | **Virtual time for scoped tasks.** Schedule cooperative tasks using recorded choices and a test clock. Use [seeded task tests][tasks] as a reference. | Race 10 ms and 40 ms timers over hundreds of schedules. Join the losing task, run its cleanup once, replay the same outcome, and flag unsupported blocking I/O. |
| SWT-055 · Blood | **Check progress and concurrent histories.** Add fair-cycle and linearizability checks to [simulation](../packages/simulation/README.md), informed by [Blood's verification library][verify]. | Find a planted starvation cycle and reject an impossible queue history. Distinguish exhaustive finite search, a bound reached, sampling and an unreachable test condition. |
| SWT-056 · Goose | **Checked compact links in immutable data.** Try [relative offsets][offset] in a versioned read-only compiler cache. Validate each target against its owner and record boundary before exposing a view. | Reject malformed lengths, links into payloads, wrong tags, cycles where forbidden and cross-image references. Compare startup, resident memory and verification cost with the current format. |
| SWT-057 · Blood | **Review native dependency permissions.** Extend the [registry](REGISTRY.md) and audit reports with explicit grants for transitive native dependencies, following [Blood's trust boundary][security]. | Adding a native object or callback transitively must require review even on a cache hit. Show the dependency chain. A grant authorizes native code with the process's privileges. |

**Performance work:** measure process startup separately from work
inside a loop. Recheck the [Language Index adapter](../tests/language_index/README.md)
without changing its algorithms or arithmetic. A smaller loop alone cannot
predict an Overall score.

**Limits:** preserve checked arithmetic, explicit effects, ownership and
destruction on every path. A missing optimizer note cannot establish that
all checks disappeared. Avoid a global change to data stacks or column
storage until a scoped prototype earns it. Blood's [security policy][security]
lists ownership gaps and unaudited TLS; this review recommends no transfer
of security-critical implementations.

[blood]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/releases/pending/v0.0.19.md
[shake]: https://github.com/sudo-kw/wasmshake/blob/54c1deaa14e05fc937713dc7eac9b37c375a5e09/src/wasm/shake.odin
[odin]: https://github.com/odin-lang/Odin/tree/633dfb5ab288a8e2c47b60c021476ac7f8df0750
[goose]: https://github.com/aardappel/goose/tree/6a4acbf24437950c4b6351f7839840149f2415c6
[layers]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/std/test/layers.blood
[simfs]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/std/sim/fs.blood
[shrink]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/pkg/verify/shrink.blood
[receipt]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/compiler/drive/test_run/receipt.blood
[cutoff]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/compiler/query/session/cutoff_tests.blood
[index]: https://github.com/aardappel/goose/blob/6a4acbf24437950c4b6351f7839840149f2415c6/docs/goose_spec.md#311-index-and-bound-types
[pre]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/compiler/check/call_pre_bounds_tests.blood#L39-L52
[track]: https://github.com/odin-lang/Odin/blob/633dfb5ab288a8e2c47b60c021476ac7f8df0750/core/mem/tracking_allocator.odin#L55-L68
[budgets]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/docs/guide/perf.md#budgets-and-overflow
[link]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/compiler/emit/link_proof.blood#L1-L32
[checks]: https://github.com/aardappel/goose/blob/6a4acbf24437950c4b6351f7839840149f2415c6/docs/goose_spec.md#L3893-L3941
[dest]: https://github.com/aardappel/goose/blob/6a4acbf24437950c4b6351f7839840149f2415c6/docs/goose_spec.md#43-the-in-place-construction-guarantee
[rollback]: https://github.com/odin-lang/Odin/blob/633dfb5ab288a8e2c47b60c021476ac7f8df0750/core/mem/rollback_stack_allocator.odin
[roots]: https://github.com/aardappel/goose/blob/6a4acbf24437950c4b6351f7839840149f2415c6/test/compiler_roots.cpp
[fixed]: https://github.com/odin-lang/Odin/blob/633dfb5ab288a8e2c47b60c021476ac7f8df0750/tests/internal/test_fixed_capacity_dynamic_array.odin#L52-L95
[soa]: https://github.com/odin-lang/Odin/blob/633dfb5ab288a8e2c47b60c021476ac7f8df0750/tests/internal/test_soa_columns.odin
[tasks]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/std/tasks_det_tests.blood#L544
[verify]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/pkg/verify/README.md
[offset]: https://github.com/aardappel/goose/blob/6a4acbf24437950c4b6351f7839840149f2415c6/docs/goose_spec.md#39-relative-references
[security]: https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/.github/SECURITY.md
