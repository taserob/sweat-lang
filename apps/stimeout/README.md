# stimeout

```sh
build/stimeout -k .2 3 sleep 10
```

Run a direct child for up to the specified decimal seconds. Use at most
three fractional digits. Zero disables the deadline. After expiry send
TERM, wait for the grace period (`-k`, default one second), then send KILL
if needed. Grandchildren are outside the deadline. The timer starts after
spawn. Polling backs off from 250 microseconds to 5 milliseconds, subject
to scheduler delays. A child already finished at a poll keeps its status.

Timeout gives 124 even when the child handles TERM. Otherwise the child's
status is preserved, with 128 plus the signal number for signals. Internal
errors give 125, launch failures 126 and missing commands 127.

In `python3 tests/test_job_cli.py --bench`, running `1 /bin/true` took
0.63 ms for stimeout and 2.00 ms for GNU timeout on Linux x86-64
(nine-run wall median after one warmup including startup).
