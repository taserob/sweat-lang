# Offline dependency audits

Run `sweat audit` against a local advisory file before building a package. The
command reads manifests without compiling or executing packages, invoking a
shell, downloading data or modifying lockfiles.

```sh
sweat audit [dir] [--workspace] --advisories FILE [--sha512 HEX] [--json|--human]
```

The directory defaults to the current package. A workspace root includes
all its members. Running at a member checks its dependency closure. Add
`--workspace` there to check the enclosing workspace, including its other
members. The command returns an error if that flag cannot resolve a workspace.

## Try a local policy

These fictional advisories exercise the matcher. They describe no known
vulnerability in the example packages.

```sh
cat > demo.advisories <<'END'
sweat-advisories-v1 2
DEMO-1 high charts 0.1.0 0.2.0
DEMO-2 moderate example_lib * *
END
sweat audit examples/analytics --advisories demo.advisories --json
```

For analytics with charts 0.1.0, this exits with status 1 and reports DEMO-1.
JSON output includes `feed_sha512`, the number of unique dependency directories
in `dependencies`, the feed count in `advisories` and a `findings` array. Each
finding gives the package name, version, advisory ID, severity and fixed version.
A null `fixed` means the feed supplies no known fix.

| Exit code | Meaning |
| --- | --- |
| 0 | The graph was checked and no advisory matched. |
| 1 | One or more advisories matched, or (with `--native-review`) the native review is incomplete: a capability has no grant, a dynamic load is unresolved, or the link receipt is missing or does not match the declared grants. |
| 2 | The audit could not finish. Check stderr for the reason. |

CI should treat both nonzero statuses as failures. Pin a reviewed snapshot
using a digest from a separate trusted source, for example a protected CI
variable holding the 128 hexadecimal digits of the expected SHA-512 digest.

```sh
sweat audit --workspace --advisories policy.advisories --sha512 "$AUDIT_SHA512" --json
```

The feed is user-maintained. Refresh it and its trusted digest together.
The digest covers the exact bytes, including line endings. The command cannot
assess the freshness, authenticity or completeness of a feed on its own.

## Feed format

The first line contains `sweat-advisories-v1`, a single space and the exact
record count from 1 through 99999 in decimal without leading zeros. Each
record contains five fields separated by single spaces.

| Field | Allowed values |
| --- | --- |
| ID | Unique identifier per affected range |
| Severity | `low`, `moderate`, `high` or `critical` |
| Package | Case-sensitive name in the dependency's own `sweat.json` |
| Introduced | First affected version, inclusive, or `*` for no lower bound |
| Fixed | First unaffected version, exclusive, or `*` for no upper bound |

Use one ID per interval. Versions follow SemVer precedence, including
prereleases and ignoring build metadata. IDs and package names start with an
ASCII alphanumeric or underscore and can also contain dots and hyphens after
the first character. IDs, names and version strings can each occupy up to
128 bytes. End every line with LF or CRLF. Blank lines, extra fields, empty
feeds, truncated records, duplicate IDs and reversed or empty intervals fail
the audit.

## Native dependency permissions (fail-closed review)

Advisory matching says nothing about code that leaves Sweat's checked
model. Add `--native-review` to make the audit also review the native
capabilities of every transitive dependency, on every run. A capability
without an explicit grant fails the audit closed (exit 1); malformed
grants, unreadable inputs and unscannable trees are exit 2 with no report.
A grant authorizes native code with the full privileges of the process
that builds and runs it: review the capability, not just the signature.

```sh
sweat audit [dir] [--workspace] --advisories FILE --native-review [--native-grants FILE] [--json|--human]
```

Sweat packages are source-only path dependencies, so native code reaches a
build in exactly these ways, and each is a separate capability:

| Capability | Detected as (identifier tokens in a dependency's `.swt` sources) |
| --- | --- |
| `extern` | The token `extern`, however it is separated from what follows — `extern "C"`, `extern/*note*/ "C"`, compact or multi-line forms all match |
| `dynlib` | A token containing `DynLib`, or a `dlopen`/`dlsym`/`dlclose` token |
| `callback` | A `fn_addr` token, any identifier containing `callback` (case-insensitive, e.g. `onCallback`), or a function-pointer type `fn(...)` |
| `native-object` | Foreign object files in the dependency tree (`.o`, `.a`, `.so`, versioned `.so.N`, `.dylib`, `.obj`, `.lib`, `.dll`, `.lo`; case-insensitive), or entries in the manifest's `native_objects` array |

Linker inputs named only on a `sweat build` command line (`.o` files,
`-lLIB`, `--link-c`) are in no manifest and are **not inspected or
enforced** by this source review: `native_objects` is a declaration the
operator is expected to honor when invoking the build, but the audit
cannot constrain build arguments. What the final link actually consumed
can instead be recorded at build time and checked afterwards; see
[Permission explanations and final link receipts](#permission-explanations-and-final-link-receipts-swt-063).
The audited root package itself is the operator's own tree, not a
dependency, and is not scanned — although its own `native_objects`
declarations are recorded so a link receipt can match them.

```sh
cat > native.grants <<'END'
sweat-native-grants-v1 2
lib@2.0.0 extern
lib@2.0.0 native-object
END
sweat audit app --advisories policy.advisories --native-grants native.grants --json
```

- The grants file is strict like the advisory feed: a
  `sweat-native-grants-v1` header with an exact count (0 revokes
  everything), then `package@version capability` lines. Invalid names,
  versions or capabilities, duplicates and trailing bytes reject the file.
  Grants pin an exact SemVer version, so an unversioned dependency can
  never be granted; `--allow-unversioned` does not waive native review.
- JSON output gains `native` (`enabled`, `findings`, `ungranted`) alongside
  the advisory fields. Each finding gives the package, version,
  capability, the file or declared object (`detail`), the full dependency
  `chain` (`root@version > ... > package@version`, first discovered path)
  and whether it is `granted`. Human output prints one
  `native <capability> <package>@<version> <detail> via <chain>` line per
  finding, marked `(granted)` or `(UNGRANTED)`.
- Review is not cached away: the scan runs before the graph's seen-cache
  can skip a dependency, findings are re-evaluated against the grants on
  every invocation, and repeated runs over an unchanged tree produce the
  same report. Within one run a dependency reached through several edges
  is reported once.
- Detection is a conservative identifier-token and directory-entry scan,
  not a parse and not a proof of absence. Whitespace or comments between
  tokens cannot hide a marker, and a marker mentioned in a comment or
  string is also flagged (the safe direction); indirect entry points that
  never name a marker token can still evade it. The scan covers the whole
  dependency tree — including the manifest `src` path (default `src/`),
  hidden files and directories, and `build/`/`target/` subtrees. Nothing
  is skipped: symlinks, unknown entry types, unopenable directories,
  unreadable sources, sources over 1 MiB, or more than 1024 files /
  16 MiB / 10000 findings per graph fail the audit closed instead of
  being passed over.
- Signed registry releases cannot contain object files at all: release
  inventory rejects hidden entries, `target/`/`build/` subtrees,
  non-regular files and unreadable directories outright, so a release
  that cannot be fully inventoried fails verification rather than being
  partially reviewed. The registry scan covers exactly the shipped,
  signed source set (hidden or build-output files in a publish checkout
  are excluded from the release and never copied). For `sweat publish`,
  `sweat resolve` and `sweat add`, set
  `SWEAT_NATIVE_GRANTS=/path/to/grants` to apply the same token scan and
  grants to every release in the verified closure, including a
  `native-object` grant for any manifest `native_objects` declaration; a
  set-but-unreadable or malformed grants file or declaration, or a
  missing grant, fails verification. When the variable is unset, registry
  commands keep their legacy behavior (integrity only) — prefer
  `sweat audit --native-review` as the gate regardless.

Run the regression suite with
`python3 tests/test_native_permissions.py --compiler ./build/sweat-stage2`.

## Permission explanations and final link receipts (SWT-063)

Each native finding also explains the transitive operation it came from.
On top of the package, version, capability, detail and dependency `chain`
it reports:

- `line` and `call_site` (`<detail>:<line>`, line omitted as `:0` for
  object files): the first marker for that capability in the file;
- `function`: the nearest preceding `fn <name>` in the same file, which is
  where a reviewer starts — for an `extern` block marker there is no
  enclosing function, so it is empty;
- `required_effects`: the effects the capability itself demands —
  `extern`, `callback` and `native-object` require `unsafe`; `dynlib`
  requires `io` and `unsafe`;
- `declared_effects`: the `io`/`async`/`unsafe` tokens textually declared
  on that function's signature, by the same conservative token scan. This
  is a heuristic pointer to the signature, not a proof that a call is
  reachable or that no other call site exists;
- `resolution` and `dynamic_target`: for `dynlib`, `literal` (with the
  first library path) only when *every* dynamic use in the file names a
  string literal — `DynLib.open("...")`, `DynLib.open_flags("...", ...)`,
  `dlopen("...")`, `dlsym(handle, "...")` and `handle.sym("...")` are all
  scanned, in every occurrence. One variable path, an alias of
  `DynLib.open` taken as a value and called later, a computed symbol name,
  or a `dynlib` marker that never reaches a load/symbol use keeps the
  finding `unresolved`, even when another use in the same file is literal
  and every grant is present; wrapper helpers do not launder this because
  the forwarding call is itself the unresolved use. Otherwise
  `not-applicable` for `extern`/`callback`, `declared` for a manifest
  `native_objects` entry and `present` for an object file found in the
  tree.

Human output prints one finding per line, for example
`native dynlib lib@2.0.0 src/lib.swt:6 via app@1.0.0 > mid@1.0.0 > lib@2.0.0 (granted) required=io,unsafe declared=io fn=load resolution=unresolved`,
followed by a summary line
`native review: complete=<bool> unresolved_dynamic=<n> link_receipt=<status> (evidence only; grants and receipts are not authentication)`.

The `native` object also gains `unresolved_dynamic` (count of `dynlib`
findings with `resolution: "unresolved"`), `complete` and
`authentication: "none"`. `complete` is true only when every finding is
granted, no dynamic load is unresolved, and the link-receipt status (below)
is `ok` or `not-required`. An incomplete review exits 1 even when every
finding is granted. Evidence is kept separate from authentication: grants
authorize named capabilities and receipts record named inputs, but neither
authenticates a package's identity or integrity — verify signatures and
lockfiles independently, as before.

### Recording the final linker inputs

```sh
sweat build app -o app.bin app/native/libx.o --link-c --link-receipt app.link-receipt
sweat audit app --advisories policy.advisories --native-grants native.grants --link-receipt app.link-receipt --json
```

`--link-receipt FILE` is a single-package x86_64-linux build option for the
`cc` link path (external `.o`/`.a`/`.so` inputs, `--link-c` or `--shared`).
After a successful link it writes one row per distinct final linker input,
in argument order (an existing receipt file is replaced):

```text
sweat-link-receipt-v1 2
file /path/to/helper.o <128-hex SHA-512 of its bytes at link time>
flag --link-c -
```

File rows carry the path exactly as passed to the linker plus its SHA-512.
Flag rows cover every `-lLIB`, `-LDIR`, `-Wl,OPT` and `--link-c` token, in
argument order. The build fails (exit 2, no output published) when a token
cannot be represented without whitespace, when the build does not take the
`cc` link path, or when the receipt path would clobber anything by alias:
the check runs just before the receipt is written, after the link, and
compares the receipt path against the output (explicit `-o` or the implicit
default), every source file, the manifest, and every linker input by
canonical absolute form (`.`/`..` segments and the invoking cwd folded),
by device+inode identity (hardlinks and symlink targets, on Linux hosts),
and by parent-directory inode plus basename (a symlinked parent directory
shadowing the real one). A receipt path that is itself a symlink, or an
existing non-regular file, is also rejected. Receipts are evidence about
one invocation: rebuilding or relinking produces a new receipt, and a
receipt for a different link must not be reused.

### Checking a receipt

`sweat audit --link-receipt FILE` implies `--native-review`; a malformed,
duplicated or unreadable receipt is exit 2 with no report, like the grants
file. `--require-link-receipt` additionally fails closed (exit 1,
`link_receipt.status: "missing"`) when no receipt is supplied. Each `file`
input is matched against the declared objects — dependency
`native_objects` declarations and tree objects (attributed to their
package, which then needs the `native-object` grant), then the audited
root's own declarations. A match is exact, or the receipt path ends with
`/<declared entry>`; a basename-only resemblance is not a match. The audit
then re-reads the input and compares its SHA-512, but only inside the
audited root: receipt paths resolve against that root (absolute paths must
already be inside it), reads are capped at 64 MiB, and anything escaping
the root is reported and never opened — see the hostile-path rules below.
Audit the directory the build was run from (or copy the inputs under the
audited root) when a receipt records paths from another tree.

The JSON `native.link_receipt` object reports `provided`, `required`,
`status` (`ok`, `incomplete`, `missing` or `not-required`), every input
with its `declared_by` package and `granted` flag (`null` where not
applicable; flag rows also carry `checked`), plus `undeclared`, `problems`
and `declared_not_linked` arrays. Status rules:

- provided with no problems → `ok`;
- provided with an undeclared (newly linked) object, a matched package
  without the `native-object` grant, a hash mismatch, an unreadable
  input, an input escaping the audited root, or an unchecked flag →
  `incomplete`, with `undeclared:<path>`, `ungranted:<pkg>@<ver>`,
  `hash-mismatch:<path>`, `unreadable:<path>`, `escapes-root:<path>` or
  `unchecked-flag:<token>` in `problems`, and exit 1;
- not provided but required, or native-object findings exist → `missing`
  (`missing-receipt` problem), `complete: false`, exit 1;
- not provided, not required and no native-object findings →
  `not-required`, which does not by itself block `complete`.

Receipt paths are hostile input. Relative paths resolve against the
audited root and are normalized lexically; anything that lands outside
that root — absolute shadow paths, `..` escapes — is reported
`escapes-root:` and never opened, which is also what confines the MCP
tool: the receipt it runs cannot steer the audit's reads outside
`SWEAT_MCP_ROOT`. Inputs inside the root are read without following
symlinks and only as regular files, so a FIFO or symlinked input reports
`unreadable:` promptly instead of blocking or being followed. (A hardlink
inside the root to a file outside it is indistinguishable from a copy by
path inspection; only its SHA-512 is ever reported.)
Flag rows are `checked: true` only for `--link-c`, which names the C
runtime the `cc` link itself selects. Every `-lLIB`, `-LDIR` and `-Wl,OPT`
token is `checked: false` with an `unchecked-flag:` problem: such tokens
can resolve arbitrary libraries or inject linker options whose effect the
audit cannot verify, so a receipt containing one can never be `ok`.

Declared objects the receipt did not link are listed in
`declared_not_linked` for visibility; not linking a declared object does
not block approval of the program that was actually linked (its grant is
still required by the finding, as before).

The MCP `sweat_audit` tool runs the same report with `--native-review`
always on: `path` and `advisories` are required, `native_grants`,
`link_receipt`, `sha512`, `workspace`, `allow_unversioned` and
`require_link_receipt` are optional, and every file argument must be a
regular file under `SWEAT_MCP_ROOT`. An incomplete approval returns the
JSON report as the tool error body (`isError` with `native.complete:
false`); an audit that cannot run surfaces its stderr text instead. The
tool is available under `SWEAT_MCP_READ_ONLY=1` because the audit neither
builds nor executes project code.

Run the receipt regression suite with
`python3 tests/test_link_receipts.py --compiler ./build/sweat-stage2 --mcp ./build/sweat-mcp`.

## Coverage and limits

- The scanner follows declared path dependencies, including optional and
  transitive ones. Workspace dependencies can inherit root paths or refer
  to sibling members by name. Multiple aliases of one normalized directory
  count once. A workspace member is itself checked when another package
  depends on it. Unused workspace declarations do not enter the graph.
- Every dependency needs a manifest with a name and valid version. The
  scanner rejects unresolved dependencies, cycles, duplicate JSON keys,
  escaped keys or identity/path strings, and ambiguous combinations such
  as both `dependencies` and `deps` in one manifest.
- Use trusted, immutable checkouts. Paths can refer to directories outside
  the project. The scanner opens regular files without following symlinks
  and rejects unreadable inputs. It checks declared versions only. Verify
  package signatures and check the lockfile independently.
- Feed size is limited to 8 MiB. Each manifest can occupy 1 MiB, with
  16 MiB total, up to 32 levels of nested JSON inside the root, and 512
  fields per object. The graph permits up to 2048 manifests, 8192 dependency
  edges and 64 active levels. The scanner stops with status 2 above
  2 million candidate comparisons or 10000 findings.

Run the regression suite with
`python3 tests/test_audit.py --compiler ./build/sweat-stage2`.
