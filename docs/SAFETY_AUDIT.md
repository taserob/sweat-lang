# Audit a Sweat dependency graph

A package can forbid `unsafe` while relying on a local library that uses
raw memory. Build the native audit tool after `make bootstrap`. Run it
from the repository root to find the source locations that need review.

```sh
./build/sweat-stage2 build tools/sweat_audit --release --strip --forbid-unsafe -o build/sweat-audit
./build/sweat-audit apps/sjq
./build/sweat-audit examples/taseos-sweat --strict --require-forbid
./build/sweat-audit apps/sfd --deny ffi --deny realtime --json
```

The first audit lists the `sjq` manifest and its dependency on `records`.
Follow the file and line numbers into `packages/records/src/lib.swt` to
review the buffer and syscall code. The second command checks all members
of a workspace where the root manifest requires safe code. The last
command reports every category and fails the policy only for FFI or
real-time assumptions.

The tool is written in Sweat with `unsafe` forbidden. It uses Linux
`openat2` (kernel 5.6 or newer) and `/proc/self/cwd`. It reads source
and JSON directly. It never invokes the compiler, runs the target,
loads native libraries from the project, or fetches dependencies.
Use `sweat audit` separately to check package advisories.

The scanner rejects duplicate JSON keys. It accepts up to 65,536 nodes
in each manifest and 2,097,152 in a baseline. Each object, array and
scalar value counts as one node, including the root.

## What the audit sees

| Category | Source markers |
|---|---|
| `unsafe` | Blocks, effects, unsafe traits and implementations. Lint declarations such as `@forbid(unsafe)` are skipped. |
| `ffi` | `extern` blocks, `export` declarations, explicit `std.ffi` paths and calls spelled `fn_addr`, `c_callN` or `c_call_…`. |
| `asm` | Inline `asm!` expressions. |
| `realtime` | `@realtime_assume`, which asks the compiler to trust a real-time boundary. |

An FFI marker identifies a review point. Even a safe `CString` import can
produce one. A count represents occurrences in source, independent of how
often that code runs. The scanner skips nested comments, character literals,
byte strings and raw strings. It examines interpolation expressions inside
ordinary and multiline strings. Locations use one-based lines and character
columns. For interpolations with escapes the location can point at the
start of the string contents.

The scan is lexical. It does not expand macros, resolve aliases, validate
function signatures, inspect the embedded standard library, verify external
binaries or prove a program safe. It can count inactive code or miss indirect
calls. Pair the inventory with the compiler's semantic checks for a trusted
build, for example `./build/sweat-stage2 check examples/capabilities --forbid-unsafe`.

## Inputs and coverage

- A target is a package directory, a workspace directory, a `sweat.json`
  file or a single `.swt` file. A single file has no dependency graph or
  manifest policy. The default target is the audit root.
- The audit root defaults to the current directory. Use `--root DIR` for
  a shared parent of the target, local dependencies and review baseline.
  Relative command arguments resolve from the current directory.
  Reported paths are relative to the audit root. Use a physical directory
  path since the tool rejects symlinks even in the supplied root.
- A workspace audit checks all included members. A member audit follows
  only its dependency graph and searches up to six parents within the
  audit root for its workspace. Member patterns allow `*` in the last
  segment. Exclusions use exact member paths.
- The tool follows `dependencies` or `deps` paths and workspace references,
  using root workspace dependency paths before sibling member names. A
  shared package is scanned once. Both mandatory and optional dependencies
  are included, along with test bodies, configuration branches and all
  `.swt` files under each source directory. Local dependencies may supply
  sources directly in their package directory.
- The tool reports an error for incomplete scans, including unresolved
  dependencies, cycles, duplicate JSON keys, symbolic links in source
  trees and files larger than 32 MiB. Interpolation scanning stops with
  an error beyond 32 nested levels or 32 unmatched expression openings
  in one literal. Source directories and dependency chains support up
  to 128 nested levels. Use literal UTF-8 in manifests to
  avoid ambiguous Unicode escapes. Use a stable checkout for reproducible
  results. The tool does not validate lockfile signatures or hashes.

## CI policy

By default the tool inventories every marker without failing on findings.
Repeat `--deny CATEGORY` for specific categories, or use `--strict` for
all four. Independently, `--require-forbid` requires an explicit package
or inherited workspace manifest lint of `"unsafe": "forbid"` or
`"unsafe": "deny"` (the `unsafe_code` alias also works). This policy
applies to every visited package. A baseline cannot waive it, and a
single-file target has no manifest to satisfy it.

| Exit | Meaning |
|---|---|
| 0 | Complete scan with no policy violations |
| 1 | Complete scan with at least one denied finding or package policy |
| 2 | Invalid arguments, unresolved graph or unreadable input |

Use `--json` for a `sweat-audit-v1` report. Each package includes its path,
source count, manifest policy and direct dependency edges. Each finding
includes its package, file, line, column, category, kind, file SHA-256,
review status and denial status. The top-level `counts` groups all findings
by category. The `denied` total also includes package policy violations.
Scan failures return an `error` field instead of a partial inventory.

### Keeping reviewed low-level code

For projects with intentional low-level code, save a JSON report from a
trusted revision, review the listed sites, and protect the reviewed report
from edits by the change under test.

```sh
./build/sweat-audit apps/sjq --json > reviewed-sjq.json
./build/sweat-audit apps/sjq --baseline reviewed-sjq.json
```

The second command denies all unreviewed categories by default. To restrict
that policy, add one or more `--deny` flags. A previous finding matches
only at the same package and file paths, line, column, category and kind,
with an identical source-file SHA-256. Changing even a comment in a file
reopens every site in that file. Use the same audit root for both runs.
The baseline covers source markers only. Review manifest and dependency
changes separately.

Run the regression suite with `python3 tests/test_safety_audit.py`. It
builds a temporary executable unless `SWEAT_AUDIT` names an existing one.
