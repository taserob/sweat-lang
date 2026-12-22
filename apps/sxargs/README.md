# sxargs

```sh
printf 'a file\0another\0' | build/sxargs -0r -P2 -n1 printf '[%s]\n'
```

Each line supplies one argument, including spaces and empty lines. Use
`-0` for arbitrary filenames. A final unterminated item counts. The default
command is `echo`. Empty input runs the command once unless `-r` is set.
No quoting, shell expansion or replacement syntax is applied. Use `--`
to finish options. Children receive EOF on stdin and share stdout and stderr.

`-n N` sets the maximum batch count (default 4096). A full batch launches
immediately. A partial batch can wait for EOF. The input argument budget is
128 KiB per batch including NUL terminators. Fixed arguments and the environment
also count toward the kernel's separate exec limit. Embedded NUL in line mode
or an item exceeding 131071 bytes fails with status 1.

`-P N` permits 1 to 256 concurrent children (default 1). Output may interleave.
Ordinary command failures give 123. Exit 255 gives 124 and a signal gives 125.
On either fatal result, dispatch stops once detected and existing workers
finish. A hanging worker can delay exit. Use [stimeout](../stimeout/) for
per-command deadlines. Launch failure gives 126 and missing commands give 127.
On Unix, PATH lookup uses the OS execute-permission check and skips regular
files without execute permission, including symlinks to them and files on
noexec mounts. If only non-executable files match, the command fails with
status 126. The check is advisory: a permission race can still fail at launch
with status 126. A name that contains `/` is used directly.

Run `python3 tests/test_job_cli.py --bench` after building the four job tools.
On Linux x86-64, 8192 NUL-separated names containing spaces piped to
`-0 -n256 -P4 /bin/true` took 10.20 ms for sxargs and 12.31 ms for GNU xargs.
These are local wall-clock medians of nine runs after one warmup, including
process startup. Command costs and scheduler load can dominate.
