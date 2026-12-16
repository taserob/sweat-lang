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
| 1 | One or more advisories matched. |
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
