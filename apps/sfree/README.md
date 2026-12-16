# sfree

Run `build/sfree [-k | -m | -g]` for a tab-separated Linux memory and
swap summary. Units are KiB by default, MiB with `-m` and GiB with `-g`.
Conversion rounds down each value independently.

Used memory is total minus available. The buffer/cache column sums
Buffers, Cached and SReclaimable. The tool requires MemAvailable and
the other reported fields in `/proc/meminfo`. It reports the values
visible through procfs without adjusting for cgroup limits.

See the [sampling tests and timings](../stopmon/README.md).
