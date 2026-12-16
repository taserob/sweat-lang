# Contributing to Sweat

[@taserob](https://github.com/taserob) is the sole maintainer and makes
release, compatibility and merge decisions. Bug reports, proposed examples
and focused patches are welcome. For sensitive issues, follow [SECURITY.md](SECURITY.md).

The [public repository](https://github.com/taserob/sweat-lang) publishes
release snapshots. Open an issue there or send a patch against a tagged
release. The maintainer integrates accepted work in the development
repository and publishes it with the next applicable release.

## Start locally

Use an x86-64 Linux checkout. Read the [bootstrap instructions](bootstrap/README.md)
and run `make bootstrap`. Use `./build/sweat-stage2` for local work.

1. Reproduce a problem with a small program. Include the command, compiler
   version, host, target and expected result. Remove private data.
2. Add a regression test. Keep shipped language tools, libraries and apps
   in Sweat. Test harnesses belong in `tests/` and editor adapters in `editors/`.
3. Run the affected tests locally and include the commands and any skips in
   the patch description. Keep unrelated changes separate.
4. For compiler or library work, run `make bootstrap`, `make check-spec`
   and `make check-dev-tools`. Run `make agent-dict` first if signatures
   changed. Add usage notes for new APIs and document target limitations.

For concurrency changes, run the stress, nested-pool and service tests.
Include timeouts and ownership checks for failure paths. For performance
changes, report the inputs, baseline revision, flags, correctness checks
and repeated measurements. See [local release checks](docs/RELEASE.md).
