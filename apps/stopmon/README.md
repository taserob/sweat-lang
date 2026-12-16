# stopmon

```sh
build/stopmon -b -n 5 --interval-ms 250 --limit 10
build/stopmon -p 123
```

This batch monitor prints one frame by default after a 1000 ms baseline
interval. Each frame includes total and available memory in KiB, a count
of readable processes matching the selection, and the top 20 by CPU
(ties by PID). Use positive integers for the interval, frame count
(`-n`), PID and row limit. Batch mode is always on. There is no terminal UI.

One fully occupied core is 100%. Each sample divides the difference in
user and system CPU ticks by measured elapsed time. Short intervals
magnify tick rounding. A new PID or changed start time has zero CPU for
its first frame. Exited processes disappear, including a selected PID.
Snapshots are sequential and can miss short-lived processes.
Memory and name fields have the same limits as [sps](../sps/README.md)
and [sfree](../sfree/README.md).

## Verification and local measurements

From the repository root with stage 2 built, run

```sh
for app in sps stopmon sfree; do
  build/sweat-stage2 build apps/$app --release --strip --no-cache --human -o build/$app
done
python3 tests/test_proc_cli.py --bench
```

Omit `--bench` to run only checks. These compare with Linux procps and
sample a CPU-bound child while other children start and exit.

Local x86-64 Linux medians in milliseconds over seven launches with output
captured through a pipe and short-lived Python children running concurrently
in a small PID namespace were as follows.

| Command | ms | Reference | ms |
|---|---:|---|---:|
| `sps -e` | 0.341 | `ps -e -o pid,ppid,s,pcpu,rss,comm` | 2.578 |
| `sfree -k` | 0.225 | `free -k` | 1.761 |
| `stopmon -b --interval-ms 100` | 100.643 | `top -b -n 2 -d 0.1` | 305.227 |

The monitor timings include sleep and startup. Both collect a delta over
a requested 100 ms interval. Top also prints its initial frame and more
system metrics, so the numbers measure different amounts of work.
