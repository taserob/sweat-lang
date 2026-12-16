# sapi

Compare the public source API of a Sweat package or workspace with a saved
baseline. The tool runs the specified compiler's `check` and `inspect --json`
commands directly. It never runs the code being inspected.

## Quick start

From the repository root, build the tool and take a snapshot of Sweat Charts.

```sh
./build/sweat-stage2 build apps/sapi --release --strip -o build/sapi
build/sapi snapshot packages/charts --compiler ./build/sweat-stage2 -o build/charts.api.json
build/sapi check packages/charts --compiler ./build/sweat-stage2 --baseline build/charts.api.json --json
```

Save a reviewed snapshot with the release that it describes. In CI, check
the candidate against that trusted file. Pin the compiler version so changes
to its inspection output cannot silently change the meaning of a snapshot.

- `sapi snapshot DIR --compiler FILE [--workspace] [-o FILE]` emits canonical
  JSON to stdout or atomically writes it to the requested file.
- `sapi check DIR --compiler FILE --baseline FILE [--workspace] [--json]`
  checks live sources against an existing snapshot.
- `sapi diff OLD NEW [--json]` compares two snapshots offline.

Supply a trusted compiler executable. Use `--workspace` for both snapshot and
check when tracking all members. Snapshots are sorted by symbol and contain
no checkout paths, timestamps or private field names. Keep the generated
JSON in its canonical form. The reader rejects reordered, duplicate or
malformed entries, symlinks, special files and files over 16 MiB.

## CI behavior

| Exit code | Meaning |
| --- | --- |
| 0 | Successful snapshot, unchanged API or only additions |
| 1 | At least one public symbol disappeared or changed |
| 2 | Invalid arguments, compiler failure, invalid input or output error |

A JSON comparison includes `compatible`, counts for `breaking` and `added`,
and sorted `changes`. Each change carries its status, qualified symbol and
the signatures before and after. A missing side is JSON null. Operational
errors go to stderr and leave the existing baseline untouched.

## What is checked

The tool compares public function signatures, parameter modes, effects,
failure types, available function contracts, realtime and must-use metadata,
public constants' types, public struct fields, enum variants and payloads,
trait signatures, trait implementations and public inherent methods. It
tracks whether a struct has private fields without recording their names or
types. Adding a variant, struct field or trait method changes the containing
declaration and counts as a potential break. Editing a function body or
renaming a private helper has no effect.

This is a conservative check of declarations available through compiler
inspection. It cannot prove binary layout or behavioral compatibility.
Type aliases, effect declarations, generic bounds, constant values and some
method attributes are absent from the current inspection format. Default
features are used. A changed declaration can remain source-compatible in
practice, while an added overload can introduce ambiguity. Use downstream
builds and tests alongside the report.

Run the regression suite with
`python3 tests/test_sapi.py --compiler ./build/sweat-stage2`.
