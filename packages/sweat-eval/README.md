# `sweat-eval` (`sweat_eval`)

Native, zero-libc evaluation framework for Sweat applications, libraries, and AI agents.

## Highlights

- **100% Safe Sweat:** `@forbid(unsafe)` and `@deny(unused_must_use)` across every module; zero external C dependencies; cross-compiles cleanly to `linux-x86_64`, `linux-aarch64`, `macos-aarch64`, and `windows-x64`.
- **Declarative JSON & TOML Suites + Builder API (`sweat_eval.spec`):** Strict duplicate-key-rejecting JSON (`std.json.parse_unique_bounded`), bounded TOML 1.0 (`std.toml.parse_with_limits`), multi-model matrix expansion (`models`), policy profiles (`local-dev`, `strict-ci`, `release-gate`), and Kahn DAG validation with cycle & unknown-dependency rejection.
- **35 Deterministic Checks (`sweat_eval.checks`):** Direct `std.proc.Command` argv execution (zero shell injection):
  - **Command & Process (10):** `cmd_ok`, `cmd_fail`, `exit_code`, `stdout_contains`, `stdout_exact`, `stdout_regex`, `stderr_empty`, `stderr_contains`, `duration_ms_lt`, `env_eq`
  - **Files & Directories (8):** `file_exists`, `file_missing`, `file_contains`, `file_regex`, `file_lines_range`, `file_bytes_max`, `file_blake3_eq`, `dir_matches`
  - **Structured Data (5):** `json_valid`, `json_path_exists`, `json_path_eq`, `json_keys_present`, `toml_valid`
  - **HTTP & Network (3):** `http_status`, `http_body_contains`, `http_json_path_eq`
  - **Snapshots & Visual Diffs (2):** `snapshot_text` (unified diff + `--update-snapshots`), `snapshot_png` (`std.image.png_decode` pixel-delta diff)
  - **Sweat-Native Quality Gates (7):** `sweat_check`, `sweat_lint_strict`, `sweat_safety_audit`, `sweat_test_leaks`, `sweat_binary_max_bytes`, `sweat_stack_max_bytes`, `sweat_allocs_max`
- **DAG Wave Runner + `sgit` CoW Worktree Isolation (`sweat_eval.runner`):** Parallel execution per independent DAG wave via `std.thread.TaskPool`, bounded retries with backoff and flaky detection, ephemeral `sgit worktree add/remove` per case (always cleaned up), p50/p95 latencies, cost/tokens tracking, and deterministic BLAKE3 `run_digest`.
- **Run Comparison (`sweat_eval.compare`):** Detects regressions, fixes, new/removed cases, pass-rate/score/latency/cost deltas, and stripped binary size deltas.
- **6 Report Formats (`sweat_eval.report`):** Canonical JSON, streaming NDJSON, Markdown, JUnit XML, TAP v14, and a self-contained dark-mode HTML dashboard.

## Running Tests & Audits

```bash
./build/sweat-stage2 test packages/sweat-eval --check-leaks --human
./build/sweat-stage2 safety-audit packages/sweat-eval --strict
./build/sweat-stage2 lint packages/sweat-eval --strict-security
```
