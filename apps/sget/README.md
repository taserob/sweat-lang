# sget

Download one HTTP URL to a file. Follow redirects by default and fail on
HTTP errors. The default name is the original URL's last path component
or `index.html` for a trailing slash. Existing implicit names fail unless
resuming. Explicit output files are replaced unless resuming.

```sh
./build/sweat-stage2 build apps/sget --release --strip --no-cache --human -o build/sget
build/sget -T 10 --max-redirect 3 http://localhost:8000/data
build/sget -c -O data http://localhost:8000/data
build/sget -O - http://localhost:8000/data
```

Use `-O FILE` or `--output-document FILE` to select a name or `-` for
stdout. `-c` or `--continue` requests the remaining bytes of a local file.
Resume assumes an unchanged remote resource and requires a matching 206
for a nonempty local file. Interrupted transfers retain partial output.

`--max-redirect N` defaults to 20. `-T SEC` or `--timeout SEC` sets
connect and idle read limits (default 30 seconds). `--connect-timeout SEC`
sets the connect limit separately. `-m SEC` or `--max-time SEC` sets a
network deadline. Use positive integer seconds. See `--help` and
`--version`. Failures exit 1.

Supports HTTP/1.0, HTTP/1.1 (with keep-alive connection reuse), RFC 9113 HTTP/2,
gzip `--compressed` streaming decompression, and zero-libc TLS 1.3 HTTPS over IPv4 and IPv6
(`-4`/`-6`, `--cacert`, `-k`/`--no-check-certificate`, `--header`). See [shared limitations and timing details](../scurl)
for DNS, redirects, file handling and test coverage. Build both tools and
run `python3 tests/test_download_cli.py --bench` from the repository root.
On one x86-64 Linux loopback run sget took a median 0.589 ms for 5 bytes
and 17.487 ms for 32 MiB to /dev/null. Curl took 6.704 ms and 13.648 ms.
GNU wget was unavailable for this run.
