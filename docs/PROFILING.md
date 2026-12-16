# Profiling native Sweat programs

Use a single x86-64 Linux executable package or source file. The compiler builds
an instrumented executable in a private staging directory, opens its descriptor,
removes the temporary file and runs the program with your permissions. Use
trusted code and representative inputs. The program inherits standard streams
and can perform ordinary side effects. Pass program arguments after `--`.

```sh
make studio
./build/sweat-stage2 trace examples/adaptive-pipeline -o build/trace.json -- compiler/src/stdlib_src.swt 2 4
./build/sweat-stage2 profile examples/analytics -o build/profile.json --save-pgo build/orders.pgo -- examples/analytics/orders.json > build/orders.html
./build/sweat-stage2 build examples/analytics --release --strip --pgo build/orders.pgo -o build/guided
```

Open `build/studio.html` locally. The timeline shows nested calls by OS thread.
Click a frame to zoom, filter the table by function name or path, or select a
row to highlight calls. CPU and allocation flame graphs combine identical
call paths. The table and overview always report the whole run. The report
uses the Sweat Charts palette and a browser canvas. The embedded script runs
offline under a hash-pinned content security policy. Export trace saves the
same event format as `sweat trace`. Run
`make build/gen-studio && build/gen-studio` to rebuild the embedded report with
[the Sweat browser adapter](../tools/gen-studio/) after editing its layout
or the shared chart theme.

## Measurements

- `profile` writes function totals to `profile.json`. `trace` also writes
  events to `trace.json`. `studio` defaults to `studio.html`. Use `-o` for
  another destination. Reports contain source paths and function names.
  They are published atomically with owner-only permissions.
- Each native function entry increments an atomic counter. Events contain
  elapsed nanoseconds, Linux thread ID, tag and thread CPU nanoseconds.
  Entry and exit tags are `2 * functionId` and `2 * functionId + 1`.
  Allocation events use tag zero and a fifth field for requested bytes.
  These count default allocator requests, including temporary allocations.
  They cannot establish live memory usage or leaks.
- The **Lock waits** view shows completed slow-path acquisitions of the
  runtime futex mutex. Each entry in `waits` contains the start offset and
  duration in nanoseconds, thread ID and function ID. A zero ID means
  runtime work. The totals `contendedLocks`, `waitNs` and `maxWaitNs` cover
  time from the failed fast path to acquisition, including rescheduling.
  Parallel waits overlap. Try-lock misses and separate condition-variable
  sleeps are excluded. Lock addresses stay out of the report.
- `readBytes` and `writeBytes` sum positive returns from the syscall intrinsic
  for read/write, pread64/pwrite64 and readv/writev on any descriptor.
  `sentBytes` and `receivedBytes` cover sendto/recvfrom and sendmsg/recvmsg.
  Runtime print calls also count as writes. Socket reads through read count
  only as reads. Mapped files, io_uring completions and external libraries bypass these
  probes. No buffer contents, file descriptors or endpoints are exported.
  Function totals for waits and transfers exclude work in nested calls.
- Wall time includes waiting. Thread CPU includes nested calls. Self CPU
  subtracts completed nested calls on the same thread. Inclusive totals
  can exceed elapsed time, especially in recursive or concurrent programs.
  Inlining and tail-call elimination can remove observable calls.
- The first 262,144 events fit in a bounded shared buffer. Call counts continue
  after the buffer fills. Check `dropped`, `invalid`, and `completed` before
  interpreting timings. A failed program can leave unfinished calls. Its
  exit status is propagated and it cannot write a training profile.
- Instrumentation reads two clocks per event and can change thread
  scheduling. Measure absolute performance separately on a normal release
  build with [sprof](../apps/sprof/README.md).

## Guided builds

`--save-pgo` records call counts keyed to the ordered source bytes and
lowered functions. `--pgo` verifies the SHA-512 fingerprint and checksum,
bypasses the build cache and places frequently called functions first.
Functions observed fewer than 16 times follow, then unobserved functions,
with explicit cold functions deferred to the final pass. Reachability and
existing optimization rules still apply. Check performance against a
representative holdout workload. Layout changes can regress some workloads.

Keep training inputs and outputs in distinct files. The digest detects
corruption and stale profiles. Only use profiles from trusted builds.
Retrain after changing code or dependencies.
