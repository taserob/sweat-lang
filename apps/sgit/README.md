# `sgit` — Native Sweat / TaseOS Version Control

`sgit` is a zero-libc, `@forbid(unsafe)` version-control CLI and 100k-agent
hub built on [`packages/sweat-vcs`](../../packages/sweat-vcs/ARCHITECTURE.md).
It combines a familiar Git-style command surface with `jj`-style stable
Change-IDs, first-class conflicts, hash-chained operation log (`sgit undo`),
dual Ed25519 + ML-DSA-65 commit signing, Sweat AST 3-way semantic merges,
pure-Sweat GitHub Packfile v2 + Smart HTTP v2 sync, signed TaseOS Cortex
`TCRX` v1 event streams, and instant copy-on-write worktrees.

## Quick start

```sh
make sgit
build/sgit init myrepo
cd myrepo
build/sgit add -A
build/sgit commit -m "initial commit"
build/sgit status --json
build/sgit log -n 5
build/sgit verify
```

## Lightweight CoW worktrees

Every worktree shares one immutable base-tree cache at
`.sgit/worktrees/_bases/<tree_oid>/` and automatically selects the fastest
copy-on-write mechanism available on the host filesystem:

1. **Linux `overlayfs`** (`--checkout <dir|auto> --mount`, when permitted)
2. **Linux `FICLONE` reflinks** (`--checkout <dir|auto>` on Btrfs/XFS/bcachefs)
3. **Hardlinks to the read-only shared base** (ext4/tmpfs, unprivileged)
4. **Pure zero-checkout overlay** (omit `--checkout` — zero extra files on disk; edits and `.deleted` tombstones live under `.sgit/worktrees/<name>/`)

```sh
# Create an instant CoW checkout at .sgit/worktrees/agent-1/checkout
sgit worktree add agent-1 --checkout auto --json

# Check, lint, test, or build directly with the Sweat compiler
sweat check --sgit-worktree agent-1
sweat test --sgit-worktree agent-1 --check-leaks
sweat safety-audit --sgit-worktree agent-1 --strict

# Or run through sgit (also works on pure overlay-only worktrees)
sgit worktree test agent-1 --check-leaks
sgit worktree status agent-1 --json
sgit worktree commit agent-1 -m "agent-1 changes" --json
sgit worktree remove agent-1 --json
```

## MCP & multi-agent hub

- **`sweat-mcp` integration:** `sweat_sgit_worktree_list` and
  `sweat_sgit_worktree_status` (available in read-only mode), plus
  `sweat_sgit_worktree_create`, `sweat_sgit_worktree_commit`, and
  `sweat_sgit_worktree_remove`, and the optional `worktree` argument on
  `sweat_check`, `sweat_lint`, `sweat_test`, `sweat_build`, and `sweat_gate`.
- **100k-agent hub:** `sgit serve --port 7448 --workers 16` enforces
  capability-scoped PQC ACLs (`sgit acl`), batches concurrent agent landings
  through the Sweat AST merge train, publishes immutable `.sepk` epochs for
  `O(1)` pulls, and serves signed hash-chained Cortex events at
  `/v1/cortex/events`.
- **Verification:** `make test-sweat-vcs`
