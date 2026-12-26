# Local security and memory checks

Use a trusted checkout on Linux x86-64. The command runs code with your
permissions. Use synthetic inputs and an isolated account without production
credentials. Run services with the dedicated HTTP harness below. A main that
waits for input or listens indefinitely will time out in the command.

## One command

```sh
make bootstrap build/sweat
build/sweat security ./my-package --repeat 10 --json
build/sweat security --app tests/concurrency/reactor.swt --json
build/sweat security ./my-package --app ./my-smoke-test --valgrind /usr/bin/valgrind --json
```

- A positional path selects a test file or package. With no paths the
  command uses the current directory. It checks the program, runs its
  tests three times by default, then runs [the sanitizer](SANITIZE.md)
  and [the race detector](RACE.md) separately. The stress step rejects
  an empty suite. A failed check stops the test branch.
- `--app PATH` selects a separate, terminating application. With only
  this flag the command skips inline tests. It runs main **three times**
  with no arguments, once in a hardened release build and twice in a
  hardened diagnostic build, under Memcheck and Helgrind. Use repeatable
  workloads without external side effects.
- The app branch requires Valgrind installed separately. It defaults to
  `/usr/bin/valgrind`. Use an absolute path for a different installation.
  For a relocated installation, also set `VALGRIND_LIB` to its tool directory.
  The compiler uses no shell. Temporary executables and logs live in a
  private directory under `/tmp` during the run.
- `--repeat` accepts 1 through 100000. `--timeout-ms` sets a per-step limit
  from 1 through 86400000, default 120000. Allow time for all repetitions
  and both tools. The parent stops a timed-out process group. Detached
  services need their own shutdown protocol.
- `--json` writes a single object containing `kind`, `ok` and `checks`.
  Each executed check has a name and exit code. Compiler diagnostics, app
  output and Valgrind reports go to stderr. Review those logs before
  sharing them. The command exits 0 on success, 1 on a failed check and 2
  on invalid usage or an unsupported host. Tool findings use 97, timeouts
  124, incomplete reports 125 and launch failures 127. A program can
  independently return the same codes. Inspect the corresponding logs.
  A missing check was never run.

## What the builds change

```sh
build/sweat build tests/concurrency/reactor.swt --release --hardened -o build/reactor
build/sweat build tests/concurrency/reactor.swt --valgrind --no-opt -o build/reactor-vg
valgrind --tool=memcheck --leak-check=full --errors-for-leak-kinds=all --track-fds=yes --error-exitcode=97 build/reactor-vg
valgrind --tool=helgrind --fair-sched=yes --scheduling-quantum=5000 --error-exitcode=97 build/reactor-vg
```

Both flags opt into a direct Linux x86-64 executable build and bypass the
build cache. Use them together or separately. Other targets, object and
library outputs, external linking and workspace builds are unsupported.

**Stack protection.** `--hardened` loads an eight-byte process guard from
Linux getrandom and makes its page read-only before main. Interrupted reads
retry. A short read, failed initialization or a guard mismatch terminates
the process with status 101. Ordinary framed functions save the guard in
their first stack slot and compare it at the common epilogue. The probe
uses the final frame size and touches each intervening 4 KiB page.
Handwritten runtime helpers, synthesized zeroizers, frameless literal
printing, naked functions and interrupt handlers have separate calling
sequences. No general stack or heap safety guarantee follows from a canary.
A generic ELF inspection tool may not recognize Sweat's native checks.

**Memory.** `--valgrind` uses a quarantine allocator for heap and buffer
objects. It marks the arena inaccessible, exposes runtime headers separately
and registers exact payload lengths and frees through
[Memcheck client requests](https://valgrind.org/docs/manual/mc-manual.html#mc-manual.clientreqs).
The command requires a clean error summary, zero outstanding blocks and
only inherited descriptors. The payload arena holds 512 MiB including
alignment and gaps, plus a separate 1 GiB virtual shadow mapping. Freed
addresses stay quarantined. A memory-intensive program can exhaust the
arena even with few live objects. Custom global allocators are rejected.
Keep the ordinary allocator tests for reuse and thread caches. Keep the
native sanitizer for pointer provenance and accesses into runtime headers.

**Concurrency.** The diagnostic build describes thread startup, completion,
join, mutex handoff, channel locks, reference release and atomic publication
through [Helgrind annotations](https://valgrind.org/docs/manual/hg-manual.html).
When a list operation observes a single owner, it acquires previous releases
of that buffer before writing in place. A still-shared list detaches without
acquiring those releases. For explicit atomics, the instruction and its
annotations run together under a FIFO gate.
Ordering tags are per address. Failed compare-exchanges acquire without
publishing. Diagnostic builds express aligned channel snapshot and futex
sequence stores as atomic exchanges. These changes affect scheduling.
Channel locking can impose more ordering than the language promises
between unrelated messages. Helgrind can miss an unordered box write when
a short-lived worker exits before the other write. Its calibration keeps
the worker alive with a handoff after the conflicting writes. The native
detector tests both versions and models individual channel slots. Neither
detector covers every possible schedule.

## Calibration and longer runs

```sh
make check-security
python3 tests/test_security_tools.py --compiler build/sweat --inject
python3 tests/test_atomic_recovery.py --compiler build/sweat
python3 tests/test_concurrency.py --compiler build/sweat --instrumented --billions
make check-soak
make check-soak SOAK_SECONDS=7200
python3 tests/test_http_load.py --compiler build/sweat --clients 32 --batches 800 --memcheck
```

Use Python 3, GNU binutils, util-linux prlimit and Valgrind on PATH.
The optional `--inject` check requires strace and permission to trace a
child process, as does the atomic recovery test. All these checks are manual.

1. `check-security` includes `check-memory`, which runs the compiler and
   ordinary binaries under Memcheck. The second harness must detect a
   one-byte overrun, a write after free, a seven-byte leak and an unordered
   shared write. It must accept valid allocation, mutex, nested join,
   publication, channel delivery and close cases. The list handoff fixture
   checks indexed writes and appends after the last reader releases its copy.
   Keeping another copy must leave unrelated box writes visible to Helgrind.
   Missing and empty tool reports also exercise the failure path.
2. Fault injection checks guard initialization failure, a short entropy
   read, protection failure and successful recovery from interruption.
   The atomic replacement test injects ENOSPC and EINTR into open, write,
   sync and rename for text and byte payloads. It verifies the previous
   file survives failed replacements, the directory has no temporary
   files left over and retry succeeds. No real volume needs to be filled.
3. The default soak lasts 60 seconds. The two-hour example keeps one
   hardened allocator process under a 256 MiB address-space limit while
   separate worker and reactor processes cycle. Each allocator round checks
   live and cumulative counts after 3,456 allocations. A separate 64 MiB
   request must succeed under 128 MiB, panic under 32 MiB, then succeed in
   a fresh process. This checks fail-stop behavior, not in-process recovery.
   For one continuous day, set `SOAK_SECONDS=86400`. Check the minute
   counters at 120, 480 and 1440 and require the final successful exit.
   A restart begins a new measurement. The watchdog fails if the allocator
   stops reporting during a longer run.
4. The HTTP harness exercises a loopback server and runs smaller cases
   under Memcheck with each allocator. The main throughput run uses the
   production allocator. Keep timing results separate from diagnostic runs.
5. The concurrency suite varies channel capacity, delays and cancellation
   points. Every sender must make progress within a deadline. A process
   timeout covers blocking receives and joins. The instrumented sweep uses
   eight seeds per process to stay within the race detector's thread history.
   Fresh processes also start eight workers together and check Ed25519,
   SHA-2, SHA-3 and AES-GCM against known answers before any warm-up.
   The full signing trace exceeds the native race detector's capacity;
   `--instrumented` uses the sanitizer for this case, and `check-security`
   runs it under Memcheck and Helgrind.
   The optional `--billions` workload checks eight threads over ten batches
   of 200 million small allocations, requiring balanced allocations and
   frees and zero live objects after each batch.

### Repeat the compiler comparison

From the root of a Linux checkout with `build/sweat`, run the following
local batches. Adjust `-P` for the available cores. Each batch builds 500
generated programs twice with caching disabled and compares stdout and
exit status. Each program also checks its live allocation count. The
command covers 100,000 programs for seeds 2026121301 through 2026121500.

```sh
seq 1 200 | xargs -P 4 -n 1 bash -c '
  python3 tests/fuzz_compiler.py --compiler ./build/sweat \
    --seed "$((2026121300 + $1))" --diff-count 500 --crash-count 0
' _
```

The generator exercises a subset of the language. Agreement between the
two builds cannot catch mistakes shared by both compiler paths.

## Model tests and replay

Run `make check-simulation` for the offline suite. For the optional
cross-checks, make Valgrind and QEMU user mode available on the Linux
x86-64 host, then run the following commands from the repository root.

```sh
python3 tests/test_simulation.py --native-tools
make check-simulation-tear TEAR=/absolute/path/to/tear
```

The first command compares both models' x86-64 reports with ARM64 under
QEMU, checks normal and planted-failure paths under Memcheck, and runs
the counter under Helgrind. The second uses an existing installation of
Tear 0.3.1 to compare action sequences, snapshots and replay tokens for
the two [models](../packages/simulation/README.md). The models control
their own actions. They complement stress tests of unrestricted threads.

## Independent review record

Use this form for one candidate. It draws on the review, testing, release
integrity and remediation practices in
[NIST SSDF 1.1](https://csrc.nist.gov/pubs/sp/800/218/final).
The maintainer retains release authority. Leave the review pending until an
independent person has examined the evidence and recorded their decision.

| Evidence | Reviewer entry |
|---|---|
| Candidate and scope | Revision, dirty changes or source digest, seed and compiler hashes, archive hashes, host, kernel, target, tools, flags and omitted areas |
| Source review (PW.7) | Follow ownership and drop insertion into both backends. Review thread lifetime, synchronization tags, allocator metadata, error paths, package trust, input limits and secret handling. Record files and assumptions. |
| Executable testing (PW.8) | Reproduce both clean and failing controls. Attach redacted reports, elapsed soak time, peak limits, skipped cases and independent workload results. |
| Release integrity (PS.2) | Rebuild independently, compare hashes and verify the candidate manifest against a separately trusted public key. Record unsigned rehearsals separately. |
| Remediation (RV.1–RV.3) | Private issue reference, impact, affected versions, cause, owner, disposition, fix revision, regression test and independent retest result |
| Decision | Reviewer identity, independence statement, date, residual risks, scope of acceptance or blockers and maintainer decision |

Follow [private reporting instructions](../SECURITY.md). Keep raw reports
private. See [release readiness](READINESS.md) for outstanding work.
