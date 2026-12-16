# Signed local package registry

Sweat can publish, find and resolve signed releases in a dedicated local
directory. A release occupies `REGISTRY/NAME/VERSION/`. Commands use local
files only. Maintain a trusted checkout and registry on a filesystem under
your control. Keep the signing key outside both.

## Publish, search and install

Run this example from the repository root with a self-hosted `sweat` on
PATH. The temporary directory contains a disposable keypair, a package
checkout, the registry and a consumer.

```sh
demo=$(mktemp -d)
mkdir -m 700 "$demo/registry"
cp -R packages/charts "$demo/charts"
sweat keygen --out "$demo/keys"
sweat sign "$demo/charts" --key "$demo/keys/sweat.key"
sweat publish "$demo/charts" --registry "$demo/registry" --pubkey "$demo/keys/sweat.pub"
sweat search chart --registry "$demo/registry"
sweat resolve charts --version '^0.1.0' --registry "$demo/registry" --pubkey "$demo/keys/sweat.pub" --json
sweat init "$demo/report"
sweat add charts --version '^0.1.0' --registry "$demo/registry" --pubkey "$demo/keys/sweat.pub" -C "$demo/report"
sweat lock "$demo/report" --check
sweat check "$demo/report"
```

Use an independently trusted public key in real projects. A successful
`resolve` or `add` verifies the selected release and its signed dependency
closure under that key. A failed verification stops resolution immediately.
The resolver never falls back to an older release after a trust failure.
Each authenticated operation copies the supplied key into a sealed,
close-on-exec Linux memory file before selecting or staging a release. The
verifier reads the same bytes throughout the graph, even if a key is
rotated concurrently. A fresh invocation uses the updated key. This
requires memfd sealing and access to `/proc/self/fd`.

| Command | Behavior |
| --- | --- |
| `sweat search [query] --registry DIR` | List names containing the case-sensitive substring in alphabetical order. Show the latest stable version, or the latest prerelease if no stable release exists. This is unverified discovery. |
| `sweat publish [dir] --registry DIR --pubkey FILE` | Stage the signed source set privately, verify it and atomically publish it. An existing release cannot be overwritten. The checkout defaults to the current directory. |
| `sweat resolve NAME --registry DIR --version RANGE --pubkey FILE` | Select and verify the highest matching version without modifying a project. |
| `sweat add NAME --registry DIR --version RANGE --pubkey FILE [-C DIR]` | Resolve, verify, update the consumer's `sweat.json` and recompute its SHA-512 `sweat.lock`. The consumer defaults to the current directory. |

Append `--json` to any command. Search emits an array of unverified entries.
Other commands emit a single verified entry with its canonical package BLAKE3
digest, package name, version and absolute path. Exit status 0 means success,
1 signals an operation failure and 2 indicates invalid arguments or output
failure.

## Version selection

Quote ranges to keep shells from interpreting operators. Each bound uses a
full major.minor.patch version. Numeric components compare by value even
beyond the machine integer limit.

| Range | Matches |
| --- | --- |
| `*` | Stable releases |
| `1.2.3` or `=1.2.3` | Exactly that SemVer precedence |
| `^1.2.3` | From 1.2.3 until 2.0.0 |
| `^0.2.3` | From 0.2.3 until 0.3.0 |
| `^0.0.3` | Only 0.0.3 |
| `~1.2.3` | From 1.2.3 until 1.3.0 |
| `>=1.2.3,<1.5.0` | Both bounds must hold |

Use commas without spaces for intersections. A prerelease is eligible only
when a comparator explicitly includes a prerelease with the same major,
minor and patch. Build metadata has no effect on precedence. For ties the
lexically greatest full version wins.

## Integrity and operational limits

- The registry must already exist. Publishing requires ownership of its
  directory and package namespace with group and other write permissions
  disabled. The publisher uses Linux atomic no-replace rename. The signed
  files are the root `sweat.json` and Sweat sources, accompanied by
  `sweat.sig`. Local keys, arbitrary assets, lockfiles and build outputs
  stay in the checkout. Use nonempty UTF-8 source files.
- The consumer stores a resolved absolute path and the requested range.
  Builds reuse the pinned directory. Re-run `add` to upgrade explicitly.
  Keep the registry mounted at the same absolute path. Maintain immutable
  releases. Registry additions to a single consumer serialize through a
  Linux advisory lock on the consumer directory. Existing read/write mode
  bits survive replacement. Editors, builds and other dependency commands
  do not share this lock. Avoid modifying or building the same project
  while the update runs.
- To publish a library with dependencies, use `sweat add --registry` on
  its checkout first. All transitive releases must use this registry and
  trust key. The verifier rejects cycles, conflicting pinned versions,
  out-of-range pins and dependencies outside the registry. It does not
  rewrite signed manifests or backtrack across incompatible pins.
- Registry verification covers release integrity at selection time.
  Use [dependency audits](DEPENDENCY_AUDIT.md) separately for advisory
  matching. Search results alone provide no evidence of authenticity.
- Limits include 4096 directory entries per listing, 2048 inventory entries
  per package, 16 MiB per source file, 32 MiB of signed files per release,
  and 32 levels of dependency traversal. The manifest limit is 1 MiB.
  A dedicated registry directory avoids mixing unrelated files into
  discovery.

## Cancellation and recovery

The publisher uses a private stage until the final no-replace rename.
Concurrent publishers of the same version cannot overwrite the winner.
While staging a release or committing a dependency update, the CLI defers
SIGHUP, SIGINT, SIGQUIT and SIGTERM. If it sees a pending cancellation at
the precommit check it discards its stage. A signal arriving after this
check may be delivered after a successful commit. Check the release or the
consumer manifest before retrying.

Manifest and lockfile updates use two individual atomic renames. The
compiler attempts to restore the manifest if the lockfile rename fails.
Uncatchable termination, storage failures or power loss can still leave
an incomplete pair or a hidden staging directory. Check `sweat lock DIR
--check` before building after an interruption. Review the manifest and
pinned dependencies before regenerating a lockfile.

Run `python3 tests/test_registry.py --compiler ./build/sweat-stage2` to check
publication races, concurrent consumer updates, cancellation, key rotation,
real signatures, ranges, transitive verification, lockfile generation and
execution of an installed dependency.
