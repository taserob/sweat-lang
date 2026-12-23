#!/usr/bin/env python3
"""ssed general-script tests: line filtering, deletion, -E/-e multiple
scripts with capture replacement, and line-range substitution.

Every case is checked byte-for-byte (stdout and exit status) against
GNU sed on generated inputs, including the corpus shapes from the
Blood cli lab (log_filter / log_delete / log_ere_multi patterns,
without depending on that fixture). A timing section measures the
literal-substitution and filter shapes against GNU sed and only
asserts loose regression bounds; the printed medians are the report.

Builds apps/ssed with the prescribed command into build/ssed92.
Python standard library only.
"""

import argparse
import hashlib
import os
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ["LC_ALL"] = "C"

INPUT_A = (
    "foo bar foo\n"
    "ERROR first error\n"
    "2026 INFO svc=svc-26 ms=900\n"
    "DEBUG second\n"
    "2026 INFO svc=svc-7 ms=42 foo\n"
    "ERROR last error\n"
    "nothing here\n"
    "svc-123 end foo\n"
)
INPUT_B = "foo bar foo\nERROR here\nlast foo"  # unterminated final line


def build_ssed(compiler):
    binary = ROOT / "build" / "ssed92"
    cmd = [str(compiler), "build", "apps/ssed", "--release", "--strip",
           "--no-cache", "-o", binary]
    last = None
    for _ in range(3):
        result = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=600)
        if result.returncode == 0:
            return binary
        last = result
        time.sleep(5)
    raise AssertionError(f"build failed: {last.stdout}\n{last.stderr}")


def run(cmd, cwd, inp=None):
    return subprocess.run(cmd, cwd=cwd, input=inp, capture_output=True, timeout=120)


def compare(ssed, args, data, name, use_stdin=False):
    with tempfile.TemporaryDirectory(prefix="ssed92-") as tmp:
        path = os.path.join(tmp, "in.txt")
        Path(path).write_bytes(data)
        if use_stdin:
            mine = run([str(ssed)] + args, tmp, inp=data)
            gnu = run(["sed"] + args, tmp, inp=data)
        else:
            mine = run([str(ssed)] + args + [path], tmp)
            gnu = run(["sed"] + args + [path], tmp)
        assert mine.returncode == gnu.returncode, (
            name, args, mine.returncode, gnu.returncode, mine.stderr, gnu.stderr)
        assert mine.stdout == gnu.stdout, (
            name, args, mine.stdout[:200], gnu.stdout[:200])


def generated_log(path, lines=4000):
    words = ["INFO", "DEBUG", "ERROR", "WARN"]
    with open(path, "w") as fh:
        for i in range(lines):
            fh.write(f"2026 level={words[i % 4]} svc=svc-{i % 97} req={i:07d} "
                     f"ms={i % 1000} msg=token{i % 13}\n")


def timing(ssed, args, path):
    def once(cmd):
        times = []
        for _ in range(5):
            t0 = time.perf_counter_ns()
            proc = run(cmd, str(path.parent))
            assert proc.returncode == 0, (cmd, proc.stderr[:200])
            times.append(time.perf_counter_ns() - t0)
        return statistics.median(times) / 1e6
    gnu = once(["sed"] + args + [str(path)])
    mine = once([str(ssed)] + args + [str(path)])
    print(f"  timing {args}: gnu={gnu:.1f}ms ssed={mine:.1f}ms ratio={mine / gnu:.3f}")
    return gnu, mine


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    ssed = build_ssed(compiler)

    a = INPUT_A.encode()
    b = INPUT_B.encode()
    cases = [
        (["s/foo/FOO/"], a, "legacy first"),
        (["s/foo/FOO/g"], a, "legacy global"),
        (["-e", "s#o#0#g"], a, "legacy -e alt delim"),
        (["s#foo#bar#"], a, "alt delim"),
        (["-n", "/ERROR/p"], a, "filter ERROR"),
        (["-n", "/^svc-[0-9]/p"], a, "filter anchored digit class"),
        (["-n", "/[[:alpha:]]\\+$/p"], a, "filter posix alpha BRE"),
        (["/DEBUG/d"], a, "delete DEBUG"),
        (["2d"], a, "delete line 2"),
        (["/ERROR/,/DEBUG/d"], a, "delete range"),
        (["-n", "2,4p"], a, "print numeric range"),
        (["-n", "/ERROR/,/svc/p"], a, "print regex range retrigger"),
        (["-n", "/ERROR/,+1p"], a, "print plus range"),
        (["-n", "3,2p"], a, "print reversed range"),
        (["-n", "$p"], a, "print last"),
        (["-n", "2,$p"], a, "print to last"),
        (["2,$d"], a, "delete to last"),
        (["$d"], a, "delete last"),
        (["1,3s/INFO/OK/"], a, "range substitution"),
        (["/ERROR/,/svc/s/o/0/g"], a, "regex range substitution"),
        (["s/\\(svc\\)-\\([0-9]\\+\\)/[\\2:\\1]/"], a, "BRE groups and plus"),
        (["-E", "s/svc-([0-9]+)/S\\1/"], a, "ERE capture"),
        (["-E", "s/[0-9]+/N/g"], a, "ERE class global"),
        (["-E", "s/(foo|bar)/X/g"], a, "ERE alternation"),
        (["-E", "-e", r"s/svc-([0-9]+)/S\1/", "-e", "1,3s/INFO/OK/", "-e", "/DEBUG/d"], a, "ERE multi corpus shape"),
        (["-E", "-e", "s/foo/FOO/;s/bar/BAR/"], a, "semicolon script"),
        (["s/o/0/2"], a, "nth substitution"),
        (["s/o/0/2g"], a, "nth and global"),
        (["-n", "s/foo/FOO/p"], a, "substitute and print flag"),
        (["s/foo/[&]/g"], a, "ampersand replacement"),
        (["s/foo//g"], a, "empty replacement"),
        (["s/x*/-/g"], a, "empty match global"),
        (["s/x*/-/"], a, "empty match first"),
        (["s/foo/\\n/"], a, "replacement newline escape"),
        (["s/bar\\t/ /"], b"bar\tfoo\n", "pattern tab escape"),
        (["s/foo/FOO/p"], b, "print flag unterminated double print"),
        (["-n", "s/foo/FOO/p"], b, "print flag unterminated"),
        (["-n", "$p"], b, "last unterminated"),
        (["/ERROR/d"], b, "delete leaving unterminated"),
        (["s/foo/FOO/g"], b, "legacy unterminated"),
        (["-n", "/zzz/p"], a, "filter no match"),
        (["s/zzz/yyy/g"], a, "substitute no match"),
        (["-E", r"s/\d+-\d+/R/"], b"a 12-34 ddd\n", "ERE backslash-d is literal"),
        (["-E", "s/[0-9]?/D/g"], b"a1b\n", "adjacent empty match skipped"),
        (["-E", "s/[0-9]+/N/g"], a, "flat class global"),
        (["-E", "s/svc-([0-9]{2,3})/[\\1]/"], a, "flat interval capture"),
        (["-n", "/ERROR/p"], b"ERROR ERROR\nx\nERROR\n", "bulk filter line once"),
        (["/foo/d"], b"foo x foo\nkeep foo\nkeep\n", "bulk delete spans"),
        (["-e", "s/FOO/DEBUG/", "-e", "/DEBUG/d"], b"FOO line\nKEEP line\n", "non-disjoint s creates deleted word"),
        (["-e", "s/E/X/", "-e", "/DEBUG/d"], b"E line\nDEBUG line\n", "non-disjoint s destroys deleted word"),
        (["-E", "-e", r"s/svc-([0-9]+)/S\1/", "-e", "2,3s/INFO/OK/", "-e", "/DEBUG/d"],
         b"svc-1 DEBUG\nsvc-2 INFO\nsvc-3 INFO\nsvc-4 INFO\n", "disjoint early delete keeps range state"),
    ]
    for script_args, data, name in cases:
        compare(ssed, script_args, data, name)
    print(f"ssed differential cases passed: {len(cases)}")

    # stdin delivery
    compare(ssed, ["-n", "/ERROR/p"], a, "filter via stdin", use_stdin=True)
    compare(ssed, ["s/foo/FOO/g"], a, "legacy via stdin", use_stdin=True)

    # multiple files: cumulative line numbers, global $
    with tempfile.TemporaryDirectory(prefix="ssed92-multi-") as tmp:
        p1 = os.path.join(tmp, "a.txt")
        p2 = os.path.join(tmp, "b.txt")
        Path(p1).write_bytes(b"one\ntwo\nthree")
        Path(p2).write_bytes(b"four\nfive\n")
        for script_args, name in [(["-n", "4p"], "multi cumulative 4p"),
                                  (["-n", "$p"], "multi global dollar"),
                                  (["-n", "2,$p"], "multi range to end")]:
            mine = run([str(ssed)] + script_args + [p1, p2], tmp)
            gnu = run(["sed"] + script_args + [p1, p2], tmp)
            assert mine.returncode == gnu.returncode == 0, (name, mine.stderr)
            assert mine.stdout == gnu.stdout, (name, mine.stdout, gnu.stdout)
        print("ssed multi-file cases passed: 3")

    # error cases: nonzero exit, no stdout
    for bad in (["s/foo/bar/zzz"], ["-n", "/unterminated"], ["y/a/b/"], ["-e"], []):
        proc = run([str(ssed)] + bad, str(ROOT))
        assert proc.returncode != 0, (bad, proc.returncode)
        assert proc.stdout == b"", (bad, proc.stdout[:100])
    print("ssed error cases passed: 5")

    # timing sanity on generated log-shaped data (loose regression bounds)
    with tempfile.TemporaryDirectory(prefix="ssed92-bench-") as tmp:
        log = Path(tmp) / "genlog.txt"
        generated_log(log, 30000)
        digest = hashlib.sha256(log.read_bytes()).hexdigest()
        print(f"generated timing input sha256={digest[:12]} bytes={log.stat().st_size}")
        gnu, mine = timing(ssed, ["s/ERROR/FATAL/g"], log)
        assert mine < gnu * 4, ("log_sub regression", gnu, mine)
        gnu, mine = timing(ssed, ["-n", "/ERROR/p"], log)
        assert mine < gnu * 4, ("log_filter regression", gnu, mine)

    print("SWEAT_SSED_CLI92_TESTS_OK")


if __name__ == "__main__":
    main()
