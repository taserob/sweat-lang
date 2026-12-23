# Compare Sweat and Blood command-line tools

These 20 workloads use six files from Blood's `cli-suite-corpus-v3`.
The [published receipt](https://github.com/anomalyco/blood-benchmarks/blob/a093f1b164ce82a11b5e2d418816631dace3a19e/results/v0.0.17/cli-suite.json)
provides file sizes, checksums and commands. The generator follows
[Blood's source](https://github.com/anomalyco/blood/blob/2d107f137191b2c89b36998034017627a48fbf34/apps/bdev/bench/cli/corpus.blood).
This comparison uses the Sweat 1.1.7 Linux x86-64 SDK and builds Blood 0.0.19
tools from source. Blood's published timings used a different version,
runner and machine.

## Reproduce

Use a fresh copy of this directory outside the source tree. On Linux x86-64,
install Python 3.11+, Git, Clang, taskset, GNU awk, GNU coreutils, GNU sed,
ripgrep and jq. Verify and extract the two SDKs before running the scripts.
Use a clean, unbuilt source checkout of Blood 0.0.19. The build script checks
the exact revision, copies the required packages into the working directory,
then builds release executables. It leaves the checkout untouched.

```sh
git clone --branch v0.0.19 --depth 1 https://github.com/anomalyco/blood.git blood-src
python3 build.py --source blood-src --sdk /path/to/sweat-sdk --blood /path/to/blood
python3 corpus.py
python3 compare.py --check
python3 compare.py --cpu 12 --runs 20 --output run.json
```

Choose a logical CPU available on your host. The original runner used
`taskset -c 6 python3 compare.py --cpu 12` inside an offline Bubblewrap
sandbox. CPU 6 captured output and CPU 12 ran each tool. Keep the CPUs on
separate physical cores. Use a new output filename for each repetition.

## Interpret the report

The cases cover regex search and counting, JSON selection, tabular aggregation,
sorting, word and character counts, and line edits. Every result is checked
against a local reference command, including exit status, stderr and output
bytes. The reference output also has to match the published SHA-256 or BLAKE3
digest, except for `wc`, which includes the local filename in its output.
An unsupported flag or output mismatch fails the run. The JSON report retains
the error alongside the other results.

The harness performs three warmups per command and then alternates which
tool runs first in each pair. Each wall-clock sample includes starting
`taskset`, launching the tool, collecting output through pipes, and waiting
for exit. Verification and input generation are outside the timer. The
report records durations in nanoseconds, medians in milliseconds, and
the number of pairs in which Sweat finished first. A `blood_over_sweat`
ratio above 1 means Sweat had the lower median. Recheck small differences
under quieter conditions before drawing conclusions.

This is a subset of the Blood CLI suite. It measures end-to-end application
behavior with cached files. Other workloads, machine configurations and
compiler versions can change the ordering.
