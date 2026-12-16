# stime

```sh
build/stime -- build/swc -l README.md
```

Run a command once, inheriting stdin, stdout and stderr. The additional
stderr line `elapsed_ns N` reports monotonic wall time from just before spawn
through the wait, excluding PATH search. CPU and memory usage are omitted.
The command's exit code is preserved. Signals give 128 plus the signal number,
wait failures 125, launch failures 126 and missing commands 127.

In `python3 tests/test_job_cli.py --bench`, `build/stime /bin/true` took
0.52 ms end to end on Linux x86-64 (nine-run median after one warmup).
This includes the timer's own startup.
