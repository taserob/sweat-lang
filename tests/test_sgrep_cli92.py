#!/usr/bin/env python3
"""sgrep two-literal split verification: correctness battery vs rg.

Builds apps/sgrep and checks, on a small generated file, the patterns
whose after-part is cut at a second required literal (the
playback of `svc-... .*ms=...` shapes): exact pattern hits, first-byte
segment rejects, later-occurrence retries (two `ms=` values on one line),
anchored variants that must keep the single-cut path, a backreference,
and flag combinations (-c/-n/-i/-v/-j1). Negative cases: no match exits
1, `\\b` remains an unsupported escape (exit 2), a newline in the pattern
is rejected, and an unterminated final line still matches. The binary is
built in a temp dir; nothing in the tree is written besides the build
cache the compiler already manages.
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
if "--compiler" in sys.argv[1:-1]:
    SWEAT = os.path.abspath(sys.argv[sys.argv.index("--compiler") + 1])

FAILED = 0


def check(name, ok, detail=""):
    global FAILED
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    if not ok:
        FAILED += 1
        if detail:
            print("      " + str(detail)[:2000].replace("\n", "\n      "))


def run(cmd, cwd=None):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, cwd=cwd, timeout=300)


LINES = [
    "2026 level=INFO svc=svc-26 ms=551 host=a",
    "2026 level=ERROR svc=svc-08 ms=823 host=b",
    "2026 level=INFO svc=svc-15 ms=900 host=c",
    "2026 level=INFO svc=svc-16 ms=901 host=d",
    "ms=999 svc=svc-01 at start",
    "svc=svc-00 ms=800 ms=100",
    "svc=svc-00 ms=100 ms=800",
    "ERROR first ms=123 second ms=987",
    "ERROR ms=88",
    "no literals here",
    "svc=svc-99 ms=999",
    "aXbXc svc=svc-05 ms=888 tail",
    "word boundary end",
    "endword boundary",
    "aaa bbb aaa",
    "",
    "svc=svc-02 ms=812 unterminated-tail",
    # Nine failing second-literal occurrences before a match: exercises the
    # bounded-retry fallback to whole-tail verification.
    "svc=svc-03 ms=100 ms=100 ms=100 ms=100 ms=100 ms=100 ms=100 ms=100 ms=100 ms=801 tail",
]

PATTERNS = [
    "svc-(0[0-9]|1[0-5]).*ms=[89][0-9]{2}",
    "ERROR.*ms=[89][0-9]{2}",
    "svc-[0-9]+.*ms=[89][0-9]{2}",
    "svc-(0[0-9]|1[0-5])",
    "^2026.*ms=[0-9]{3}",
    "ms=[0-9]{3}$",
    "svc-(0[0-9]|1[0-5]).*ms=8[0-9][0-9]$",
    "(aaa) \\1",
    "aXb.*c svc",
    "svc=svc-0[0-9] ms=[0-9]+",
    ".*ms=999.*",
    "ERROR.*second.*ms=987",
    "svc=svc-02 ms=812 unterminated-tail",
    "",
    "ZZZNOTPRESENT",
]

FLAGSETS = [[], ["-c"], ["-n"], ["-i"], ["-v"], ["-j", "1"], ["-j", "1", "-c"], ["-w"]]


def main():
    if not os.path.exists(SWEAT):
        print(f"compiler not found: {SWEAT}")
        return 1
    rg = shutil.which("rg")
    work = tempfile.mkdtemp(prefix="sgrep92-")
    try:
        print("=== sgrep two-literal split correctness (vs rg) ===")
        exe = os.path.join(work, "sgrep")
        b = run([SWEAT, "build", "apps/sgrep", "--release", "--strip",
                 "--no-cache", "-o", exe], cwd=ROOT)
        check("build apps/sgrep --release --strip", b.returncode == 0,
              b.stdout + b.stderr)
        if b.returncode != 0:
            return 1

        path = os.path.join(work, "t.txt")
        with open(path, "w") as f:
            f.write("\n".join(LINES))  # final line intentionally unterminated

        if rg:
            bad = []
            for pat in PATTERNS:
                for flags in FLAGSETS:
                    args = flags + [pat, path]
                    want = run([rg, *args])
                    got = run([exe, *args])
                    if got.stdout != want.stdout or got.returncode != want.returncode:
                        bad.append((args, want.returncode, got.returncode,
                                    want.stdout[:200], got.stdout[:200],
                                    got.stderr[:200]))
            check(f"sgrep == rg on {len(PATTERNS) * len(FLAGSETS)} pattern/flag cases",
                  not bad, bad[:3])
        else:
            print("  [SKIP] rg comparisons (rg not on PATH)")

        # Spot counts known by construction, independent of rg.
        def count(pat):
            r = run([exe, "-c", pat, path])
            return r.returncode, r.stdout.strip()

        check("svc two-literal count is exact (svc-00..15 with ms 8xx/9xx)",
              count("svc-(0[0-9]|1[0-5]).*ms=[89][0-9]{2}") == (0, "7"),
              count("svc-(0[0-9]|1[0-5]).*ms=[89][0-9]{2}"))
        check("ERROR two-literal count retries later ms= values",
              count("ERROR.*ms=[89][0-9]{2}") == (0, "2"),
              count("ERROR.*ms=[89][0-9]{2}"))
        check("no-match exits 1 (count output identical to rg's, checked above)",
              count("ZZZNOTPRESENT")[0] == 1 and count("ZZZNOTPRESENT")[1] in ("", "0"),
              count("ZZZNOTPRESENT"))
        check("unterminated final line matches",
              run([exe, "svc=svc-02 ms=812", path]).stdout
              == "svc=svc-02 ms=812 unterminated-tail\n",
              run([exe, "svc=svc-02 ms=812", path]).stdout)

        # Negative / unsupported cases keep their established exit codes.
        r = run([exe, "\\bend\\b", path])
        check("\\b remains an unsupported escape (exit 2, no stdout)",
              r.returncode == 2 and r.stdout == "", (r.returncode, r.stderr))
        r = run([exe, "line1\nline2", path])
        check("newline in pattern rejected (exit 2)",
              r.returncode == 2 and r.stdout == "", (r.returncode, r.stderr))
        r = run([exe, "[unclosed", path])
        check("malformed regex rejected (exit 2)",
              r.returncode == 2 and r.stdout == "", (r.returncode, r.stderr))
        r = run([exe, "svc-\\d+", os.path.join(work, "missing.txt")])
        check("missing file is an error (exit 2)",
              r.returncode == 2, (r.returncode, r.stderr))

        # -z parallel archive search over a directory: .gz (always) and
        # .zst (when zstd is available), compared sorted against rg -z.
        import gzip as _gzip
        adir = os.path.join(work, "archives")
        os.makedirs(adir)
        payload = ("alpha needle one\nbeta other\nneedle two svc-07 ms=812\n"
                   "gamma needle three\n")
        with _gzip.open(os.path.join(adir, "a.txt.gz"), "wt") as f:
            f.write(payload)
        with open(os.path.join(adir, "b.txt"), "w") as f:
            f.write("plain needle four\nno hit here\n")
        zstd = shutil.which("zstd")
        if zstd:
            with open(os.path.join(adir, "c.txt.zst"), "wb") as out:
                subprocess.run([zstd, "-q", "-c"], input=payload.encode(),
                               stdout=out, check=True)
        if rg:
            args = ["-z", "-j", "4", "needle", adir]
            want = run([rg, *args])
            got = run([exe, *args])
            check("-z parallel archive directory search == rg -z (sorted lines)",
                  got.returncode == want.returncode
                  and sorted(got.stdout.splitlines()) == sorted(want.stdout.splitlines()),
                  (want.returncode, got.returncode, got.stdout[:300], got.stderr[:200]))

        print(f"\nResults: {'FAIL' if FAILED else 'PASS'} ({FAILED} failures)")
        return 1 if FAILED else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
