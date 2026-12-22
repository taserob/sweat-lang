# Sweat Documentation Hub

> **Looking for instant search?** Browse the full interactive documentation online at **[sweat.sh/docs](https://sweat.sh/docs/)**.

## Core References

| Document | Description |
|---|---|
| [Developer preview](PREVIEW.md) | Install, switch and remove the standalone Linux archives |
| [Readiness](READINESS.md) | Local results, gaps and independent verification |
| [Offline packages](../packages/README.md) | Package catalog and first project |
| [Release checklist](RELEASE.md) | Local verification, compatibility and roadmap |
| [Collections and text](COLLECTIONS.md) | Queues, heaps, lookup, set operations, builders, lazy parsing and benchmarks |
| [SPEC.md](../SPEC.md) | Normative Sweat language specification (32 verified grammar blocks) |
| [grammar.lark](grammar.lark) | Authoritative EBNF token & syntax grammar (checked byte-identical to `SPEC.md` §8) |
| [diagnostics.md](diagnostics.md) | Structured JSON diagnostic & fix-it schema (`--json` / `--human`) |
| [TEMPLATES.md](TEMPLATES.md) | Start a concurrent CLI, library or HTTP service |
| [NESTED_POOL.md](NESTED_POOL.md) | Join child tasks in bounded worker pools |
| [Stack depth](STACK_DEPTH.md) | Set stack budgets and inspect direct recursive calls |
| [Test allocations](TEST_ALLOCATIONS.md) | Measure and limit allocations per native unit test |
| [Bootstrap](../bootstrap/README.md) | Sweat seed, checksums and reproducible builds |
| [PERFORMANCE.md](PERFORMANCE.md) | Tuning worker counts, file transfers and frame latency |
| [PROFILING.md](PROFILING.md) | CPU, lock and I/O profiles, Studio and profile-guided builds |
| [STRESS.md](STRESS.md) | Repeated parallel tests with bounded run times |
| [RACE.md](RACE.md) | Race detection on instrumented tests |
| [Local security checks](SECURITY_TESTING.md) | Hardened builds, Valgrind controls, pressure testing and independent review |
| [Deterministic simulation](../packages/simulation/README.md) | Explore worker schedules, shrink failures and exchange exact-action replay tokens with Tear |
| [SANITIZE.md](SANITIZE.md) | Memory diagnostics |
| [FUZZING.md](FUZZING.md) | Reproducible byte properties and shrinking |
| [sapi](../apps/sapi/README.md) | Compare public package signatures with a reviewed baseline |
| [REGISTRY.md](REGISTRY.md) | Signed local package registry |
| [DEPENDENCY_AUDIT.md](DEPENDENCY_AUDIT.md) | Advisory feed and dependency checks |
| [AUDIT.md](AUDIT.md) | Specification & security hardening audit |
| [BROWSER_BENCHMARK.md](BROWSER_BENCHMARK.md) | Real-world application benchmark: Sweat vs. Rust (`tase-browser`) |
| [LINGUIST.md](LINGUIST.md) | GitHub Linguist registration guide & TextMate grammar (`taserob/grammar`) |

## AI Agent Reference (`docs/agent/`)

Run `make agent-dict` to refresh public standard library symbols, diagnostics and verified recipes. The [generated primer](agent/llms.txt) lists the current counts.

| File | Purpose |
|---|---|
| [AGENTS.md](../AGENTS.md) | Fast agent workflow & compiler invariants |
| [agent/llms.txt](agent/llms.txt) | Compact high-signal primer for small context windows |
| [agent/llms-full.txt](agent/llms-full.txt) | Complete single-file reference with the extracted stdlib signatures |
| [agent/dictionary.json](agent/dictionary.json) | Structured machine-readable API dictionary |
| [agent/mcp.json](agent/mcp.json) | Ready-to-use MCP configuration for [`build/sweat-mcp`](../tools/sweat-mcp/) |

## Governance

- [CONTRIBUTING.md](../CONTRIBUTING.md) — Maintainer, local tests and contribution guidance
- [SECURITY.md](../SECURITY.md) — Private security reports and preview limitations
- [LICENSE](../LICENSE) — MIT License (Copyright (c) 2026 Tase Technologies)
- [TRADEMARK.md](../TRADEMARK.md) — Sweat trademark policy
