# Bootstrapping Sweat

Run `make bootstrap` on x86-64 Linux with GNU Make, coreutils, `xz` and `cmp`.
The default build works offline. It verifies and unpacks a static Sweat
compiler to `./sweat`, builds the current compiler three times with the
cache disabled and compares stages 2 and 3 byte for byte. Use
`build/sweat-stage2` for development. Use the seed only to build stage 1.

## Trust and reproduction

The seed is an executable trust dependency. Its checksums detect corruption.
Review the revision and verify the repository independently before trusting
the supplied compiler. A matching fixpoint demonstrates reproducibility
under that compiler and cannot independently establish its trustworthiness.

The seed was built from the Sweat compiler at
[`v1.0.0`](https://github.com/taserob/sweat-lang/tree/v1.0.0/compiler).
The uncompressed executable has SHA-256
`3c51743044b0dec8c6ec2c2a159c086b26fd9b8835976a363983f5872585df45`.
The Makefile pins both that digest and the compressed archive digest.

To reproduce it using an independently trusted compatible compiler, run
the following from that release source directory. Use a fresh directory
and the relative input path shown here to keep source paths identical.

```sh
set -eu
trusted=/absolute/path/to/trusted/sweat
work=$(mktemp -d)
cp -R compiler "$work/"
(
  cd "$work"
  "$trusted" build compiler --no-cache --strip --release -o seed
  ./seed build compiler --no-cache --strip --release -o check
  cmp seed check
  sha256sum seed
)
xz -dc bootstrap/sweat-linux-x86_64.xz | cmp - "$work/seed"
```

For a build that skips the archive entirely, use a clean checkout and
`make bootstrap SWEAT_SEED=/absolute/path/to/trusted/sweat`. This path
also supports Linux AArch64 with a suitable host compiler. Keep the seed
outside the output directory. To refresh the archived seed, repeat the
procedure above with the reviewed revision, use `xz -T1 -6 -k seed`,
update both digests and this revision record and verify a clean bootstrap.

The `--stage0` CLI switch exercises the historical language subset. Run
`python3 tests/run_stage0_tests.py` after bootstrap to check diagnostics,
program behavior, ELF output and the Sweat x86-64 encoder against independent
reference bytes.
