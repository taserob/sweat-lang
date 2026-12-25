# `seval` — Native Sweat Evaluation CLI

`seval` is the standalone, zero-libc native CLI for `packages/sweat-eval`.

## Usage

```bash
seval --version
seval init eval-suite.json --template basic|sweat-pkg|agent-worktree
seval validate eval-suite.json [--json]
seval list eval-suite.json [--json]
seval run eval-suite.json \
  [--profile local-dev|strict-ci|release-gate] \
  [--filter TAG_OR_ID] \
  [-j N] \
  [--update-snapshots] \
  [--format json|ndjson|md|junit|tap|html] \
  [--out FILE] \
  [--save-run FILE]
seval compare baseline.json candidate.json \
  [--fail-on-regression] \
  [--format json|md] \
  [--out FILE]
```

## Policy Profiles

- `local-dev`: Allows warnings and configured retries; `fail_fast = false`.
- `strict-ci`: Caps retries at `1`, enforces `--strict-security` on Sweat checks, fails on skipped dependencies or warnings.
- `release-gate`: Forces `retries = 0`, `--strict-security`, `--check-leaks`, requires 100% pass rate and 0 flaky cases.

## Environment Overrides

- `SWEAT_BIN`: Path to Sweat compiler binary (defaults to `./build/sweat-stage2` if present, else `sweat`).
- `SGIT_BIN`: Path to `sgit` binary for CoW worktree isolation (defaults to `./build/sgit` if present, else `sgit`).
