# sps

Run `build/sps -e` for every visible PID or `build/sps -p 123` for one.
The default is all processes. Output is tab-separated and ordered by PID.
A missing selected process yields only the header and status 1.

CPU is lifetime user plus system time divided by elapsed time since start,
truncated to tenths of a percent. A process younger than one clock tick
can show zero. RSS is the approximate resident page count from Linux
`/proc/PID/stat` converted to KiB. It may differ from procps readings.
COMMAND is the kernel name with nonprintable and non-ASCII bytes replaced
by question marks. Inaccessible and vanished entries are skipped.
The tool reads page size and tick rate from the 64-bit little-endian auxv.

See the [sampling tests and timings](../stopmon/README.md).
