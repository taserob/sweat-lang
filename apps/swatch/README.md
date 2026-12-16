# swatch

```sh
build/swatch -n .5 -c 3 -e date
```

Run the command immediately, then wait `-n` seconds after each completion
(default 2, up to three fractional digits). Zero repeats without delay.
`-c` limits the number of runs to a positive count. Without it the loop
continues indefinitely. `-e` stops on the first failed run. Output accumulates
on the inherited streams. There is no terminal repaint or shell expansion.

Return the final command status, using 128 plus the signal number if killed.
Wait failures give 125, launch failures 126 and missing commands 127.

In `python3 tests/test_job_cli.py --bench`, `-c 10 -n 0 /bin/true` took
3.63 ms total on Linux x86-64 (nine-run wall median after one warmup
including startup).
