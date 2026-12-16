# star

Create, list and extract uncompressed, gzip (`-z` / `--gzip`), and Zstandard
(`--zstd`) tar archives in native Sweat. Build and test from the repository root.

```sh
./build/sweat-stage2 build apps/star --release --strip --no-cache --human -o build/star
python3 tests/test_star_cli.py
build/star -cf tree.tar apps/star
build/star -tf tree.tar
mkdir restored
build/star -xf tree.tar -C restored --max-bytes 1048576 --max-entries 100
build/star -c -C apps/star . | tar -tf -
```

Choose one of `-c`, `-t` and `-x`. Use `-f ARCHIVE` or combine it with the
mode as shown above. An omitted archive or `-` uses standard input or
output. `-C DIR` selects an existing directory for all input paths or for
extraction. The archive path stays relative to the working directory.
Use `--` before paths starting with a dash. Errors exit with status 2.

## Scope and limits

* Creation walks relative paths in sorted depth-first order, including
  hidden files and empty directories. It writes ustar with PAX path records
  when needed. Use a fresh archive name. Files with multiple hard links
  are stored independently. Timestamps and ownership are set to zero.
* Listing and extraction process the whole archive. Only directories and
  regular files are supported. Both operations reject absolute paths,
  parent traversal, duplicate normalized names, links and special entries.
  Paths are limited to 4096 bytes and 130 slash-separated parts of at most
  255 bytes each. Two trailing zero blocks are required.
* The archive limit is 128 MiB including headers and padding.
  `--max-bytes N` lowers the total payload budget from 134217728 bytes.
  `--max-entries N` lowers the count from 65536 including directories.
  Both use decimal integers. Sweat's `std.archive` buffers the archive
  and member data in memory. These budgets are checked after parsing
  and before extraction. Peak memory can exceed the archive size.
* Extraction uses directory handles and refuses to replace files or follow
  symlinks. New directories are private. Files use owner read/write plus
  the stored owner execute bit, subject to umask. Filesystem errors may
  leave earlier entries in place. There is no metadata restoration or
  member selection; `-z`/`--gzip` and `--zstd` integrate gzip and Zstandard
  compression/decompression.

## Local timing

Run `python3 tests/test_star_cli.py --bench` to check interoperability and
failure cases first, then time five create-and-extract runs per tool.
On Linux x86-64 the median was **39.70 ms for star** and **8.80 ms for
GNU tar 1.35**. Each run includes both process launches, writing a new
archive and extracting 256 files of 4096 bytes in 16 subdirectories.
The script compares the full tree after each timed run.
