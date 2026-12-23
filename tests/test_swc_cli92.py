#!/usr/bin/env python3
"""Correctness tests for apps/swc, including UTF-8 character counting (-m).

Builds apps/swc with the given compiler and compares every flag
combination against a Python model of GNU wc semantics:

* lines = count of LF bytes; bytes = file size;
* words = maximal runs of bytes outside ASCII whitespace [space, \\t, \\n,
  \\v, \\f, \\r] (bytes >= 0x80 are word constituents);
* chars = number of Unicode code points for valid UTF-8 input (swc counts
  bytes that are not UTF-8 continuation bytes, which is chunk-boundary
  safe; for invalid UTF-8 the same deterministic classification is used),
  except under an explicit LC_ALL=C or LC_ALL=POSIX, where a byte is a
  character exactly as in GNU wc under the C/POSIX locale -- including for
  invalid bytes. LC_ALL=C.UTF-8 and an unset LC_ALL keep UTF-8 counting.
  When only bytes and/or C-locale characters are requested, a regular
  file with size > 0 is answered from its size without reading (the GNU
  wc / Blood stat shortcut); size-0 files (empty files and pseudo-files
  such as procfs, which report size 0 despite having content), stdin,
  directories and non-regular files always take the reading path.

Also covers stdin (implicit and "-"), multiple files with a total line,
"--" handling, missing-file and directory errors, unknown options,
--help/--version, long options, output field ordering, and multibyte
characters / words straddling the 256 KiB read boundary. Timing against
the reference wc is available with --bench (reported, never asserted).

Python standard library only.
"""

import argparse
import os
import re
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "swc"
WORD_RE = re.compile(rb"[^\x09-\x0d\x20]+")


def run_cmd(command, cwd=ROOT, timeout=300, input_bytes=None, env=None):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, input=input_bytes, env=env,
        capture_output=True, timeout=timeout,
    )
    return result.returncode, result.stdout, result.stderr


def env_with_lc_all(value):
    """Environment with LC_ALL removed (value None) or set to value."""
    env = {k: v for k, v in os.environ.items() if k != "LC_ALL"}
    if value is not None:
        env["LC_ALL"] = value
    return env


def model(data: bytes):
    return {
        "lines": data.count(b"\n"),
        "words": len(WORD_RE.findall(data)),
        "bytes": len(data),
    }


def model_chars(data: bytes):
    try:
        return len(data.decode("utf-8"))
    except UnicodeDecodeError:
        return len(data) - sum(1 for b in data if b & 0xC0 == 0x80)


def parse_line(line: bytes, fields, named: bool):
    parts = line.decode("utf-8", "surrogateescape").split()
    if named:
        assert len(parts) == len(fields) + 1, (line, fields)
        counts, name = parts[:-1], parts[-1]
    else:
        assert len(parts) == len(fields), (line, fields)
        counts, name = parts, ""
    return {field: int(value) for field, value in zip(fields, counts)}, name


def fields_for(flags: str):
    order = [("l", "lines"), ("w", "words"), ("m", "chars"), ("c", "bytes")]
    if not flags:
        return ["lines", "words", "bytes"]
    return [name for short, name in order if short in flags]


class Swc:
    def __init__(self, exe):
        self.exe = exe

    def __call__(self, args, cwd, input_bytes=None, lc_all=None):
        # Default to an unset LC_ALL (UTF-8 counting) so results do not
        # depend on the environment the test harness itself runs under.
        return run_cmd([self.exe, *args], cwd=cwd, input_bytes=input_bytes,
                       env=env_with_lc_all(lc_all), timeout=120)


def check_file(swc, work, name, data, flag_sets):
    path = work / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    expect = model(data)
    expect["chars"] = model_chars(data)
    for flags in flag_sets:
        fields = fields_for(flags)
        args = ([f"-{flags}"] if flags else []) + [name]
        rc, out, err = swc(args, work)
        assert rc == 0, (args, rc, out, err)
        assert err == b"", (args, err)
        lines = out.decode("utf-8", "surrogateescape").splitlines()
        assert len(lines) == 1, (args, out)
        got, got_name = parse_line(lines[0].encode(), fields, named=True)
        assert got_name == name, (args, got_name)
        assert got == {f: expect[f] for f in fields}, (args, got, expect)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    parser.add_argument("--bench", action="store_true",
                        help="also report (never assert) medians vs reference wc")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory(prefix="swc92-") as tmp:
        work = Path(tmp)
        exe = work / "swc"
        rc, out, err = run_cmd(
            [compiler, "build", APP, "--release", "--strip", "--no-cache", "-o", exe],
            timeout=600)
        assert rc == 0, (out, err)
        swc = Swc(exe)
        flag_sets = ["", "l", "w", "c", "m", "lw", "lwc", "lwcm", "clwm", "mw"]

        # Basic shapes, ASCII whitespace taxonomy (incl. VT/FF/CR), binary data.
        cases = {
            "empty": b"",
            "one": b"a",
            "nl": b"\n",
            "noeol": b"hello world",
            "seps": b" \t\n\v\f\r aa\tbb\ncc\r\ndd  ",
            "crlf": b"one two\r\nthree\r\n",
            "binary": bytes(range(256)) * 4,
            "nul": b"a\x00b c\x00\n",
            "manywords": b"word " * 5000 + b"\n" + b"x" * 9999,
            "vt": b"alpha\vbeta gamma\v\vdmore words here\n",
        }
        for name, data in cases.items():
            check_file(swc, work, name, data, flag_sets)

        # Valid UTF-8: 2/3/4-byte sequences, combining marks, mixed scripts.
        utf8 = "héllo wörld\n你好世界\nemoji 😀🎉 é\nΩ≈ç√∫˜µ≤≥÷\n".encode("utf-8")
        check_file(swc, work, "utf8.txt", utf8, flag_sets)
        # Invalid UTF-8: -m uses the documented bytes-minus-continuations
        # classification; other counters are unaffected and must not crash.
        invalid = b"ok \xff\xfe bad \xc3\x28 seq \xe2\x82\n"
        check_file(swc, work, "invalid.bin", invalid, ["", "l", "w", "c", "lwcm"])

        # Multibyte characters and words straddling the 1 MiB read boundary.
        boundary = 262144
        straddle = b"a" * (boundary - 1) + "é".encode() + b" tail words\n" + b"b" * 100
        check_file(swc, work, "straddle.txt", straddle, ["l", "w", "c", "m", "lwcm"])
        wordspan = b"x" * (boundary - 1) + b"y" + b" " * 10 + b"z\n"
        check_file(swc, work, "wordspan.txt", wordspan, ["l", "w", "m"])
        check_file(swc, work, "big.txt", (b"alpha beta gamma\n" * 200000), flag_sets)

        # Long options and combined short options agree on field order.
        p = work / "opts.txt"
        p.write_bytes(utf8)
        rc, out, err = swc(["--lines", "--words", "--chars", "--bytes", "opts.txt"], work)
        assert rc == 0 and err == b"", (rc, out, err)
        got, _ = parse_line(out.splitlines()[0], ["lines", "words", "chars", "bytes"], named=True)
        exp = model(utf8)
        exp["chars"] = model_chars(utf8)
        assert got == exp, (got, exp)

        # --help / --version / unknown option.
        rc, out, err = swc(["--help"], work)
        assert rc == 0 and out.startswith(b"Usage: swc"), (rc, out, err)
        rc, out, err = swc(["--version"], work)
        assert rc == 0 and out == b"swc 0.1.0\n", (rc, out, err)
        rc, out, err = swc(["-z", "opts.txt"], work)
        assert rc == 2 and out == b"" and err == b"swc: unknown option -z\n", (rc, out, err)

        # stdin: implicit (no path, no name printed) and explicit "-".
        data = "stdin words here\nsecond line\n".encode()
        for argv in ([], ["-"], ["-lwcm"]):
            rc, out, err = swc(argv, work, input_bytes=data)
            assert rc == 0 and err == b"", (argv, rc, out, err)
            fields = fields_for("lwcm" if argv == ["-lwcm"] else "")
            named = argv == ["-"]
            got, name = parse_line(out.splitlines()[0], fields, named=named)
            exp = model(data)
            exp["chars"] = model_chars(data)
            assert name == ("-" if named else ""), (argv, name)
            assert got == {f: exp[f] for f in fields}, (argv, got, exp)

        # Multiple files: per-file lines plus a total line.
        (work / "a.txt").write_bytes(b"one two\nthree\n")
        (work / "b.txt").write_bytes("héllo\n".encode())
        rc, out, err = swc(["-lwm", "a.txt", "b.txt"], work)
        assert rc == 0 and err == b"", (rc, out, err)
        rows = out.decode().splitlines()
        assert len(rows) == 3 and rows[2].endswith("total"), out
        totals = [0, 0, 0]
        for row in rows[:2]:
            got, _ = parse_line(row.encode(), ["lines", "words", "chars"], named=True)
            for i, f in enumerate(["lines", "words", "chars"]):
                totals[i] += got[f]
        got, _ = parse_line(rows[2].encode(), ["lines", "words", "chars"], named=True)
        assert [got[f] for f in ["lines", "words", "chars"]] == totals, (got, totals)

        # "--" stops option parsing; a file literally named -l is counted.
        (work / "-l").write_bytes(b"dash named\n")
        rc, out, err = swc(["--", "-l"], work)
        assert rc == 0, (rc, out, err)
        got, name = parse_line(out.splitlines()[0], ["lines", "words", "bytes"], named=True)
        assert name == "-l" and got == {"lines": 1, "words": 2, "bytes": 11}, (got, name)

        # Missing files and directories: exit 1, others still counted, total kept.
        rc, out, err = swc(["-l", "a.txt", "missing.txt", "b.txt"], work)
        assert rc == 1, (rc, out, err)
        assert b"missing.txt" in err, err
        assert len(out.decode().splitlines()) == 3, out  # a.txt, b.txt, total
        rc, out, err = swc(["-l", "."], work)
        assert rc == 1 and out == b"" and b"." in err, (rc, out, err)

        # Locale semantics for -m, and the regular-file size shortcut.
        utf8_bytes = utf8
        codepoints = model_chars(utf8_bytes)
        for lc_all, want_chars in [(None, codepoints), ("C.UTF-8", codepoints),
                                   ("C", len(utf8_bytes)), ("POSIX", len(utf8_bytes))]:
            rc, out, err = swc(["-m", "utf8.txt"], work, lc_all=lc_all)
            assert rc == 0 and err == b"", (lc_all, rc, out, err)
            got, _ = parse_line(out.splitlines()[0], ["chars"], named=True)
            assert got["chars"] == want_chars, (lc_all, got, want_chars)
        # Invalid bytes: bytes under LC_ALL=C/POSIX, classification otherwise.
        for lc_all, want_chars in [(None, model_chars(invalid)), ("C", len(invalid)),
                                   ("POSIX", len(invalid))]:
            rc, out, err = swc(["-m", "invalid.bin"], work, lc_all=lc_all)
            assert rc == 0 and err == b"", (lc_all, rc, out, err)
            got, _ = parse_line(out.splitlines()[0], ["chars"], named=True)
            assert got["chars"] == want_chars, (lc_all, got, want_chars)
        # stdin under LC_ALL=C counts bytes from the pipe (no shortcut).
        rc, out, err = swc(["-m"], work, input_bytes=invalid, lc_all="C")
        assert rc == 0 and err == b"", (rc, out, err)
        got, _ = parse_line(out.splitlines()[0], ["chars"], named=False)
        assert got["chars"] == len(invalid), got
        # Shortcut correctness: big regular file, empty file, /dev/null,
        # a pseudo-file reporting size 0, and a directory error.
        big_size = (work / "big.txt").stat().st_size
        for cmd, lc_all in [(["-c", "big.txt"], None), (["-m", "big.txt"], "C"),
                             (["-cm", "big.txt"], "C"), (["-c", "empty"], None),
                             (["-m", "empty"], "C")]:
            fields = fields_for("".join(a[1:] for a in cmd if a.startswith("-")))
            rc, out, err = swc(cmd, work, lc_all=lc_all)
            assert rc == 0 and err == b"", (cmd, lc_all, rc, out, err)
            got, _ = parse_line(out.splitlines()[0], fields, named=True)
            want = 0 if "empty" in cmd[1] else big_size
            assert all(v == want for v in got.values()), (cmd, lc_all, got, want)
        rc, out, err = swc(["-c", "/dev/null"], work)
        assert rc == 0 and out == b"0 /dev/null\n", (rc, out, err)
        proc_version = Path("/proc/version")
        if proc_version.is_file():
            want = len(proc_version.read_bytes())
            for cmd, lc_all in [(["-c"], None), (["-m"], "C")]:
                rc, out, err = swc([*cmd, "/proc/version"], work, lc_all=lc_all)
                assert rc == 0, (cmd, lc_all, rc, out, err)
                got, _ = parse_line(out.splitlines()[0], fields_for(cmd[0][1:]), named=True)
                assert list(got.values()) == [want], (cmd, lc_all, got, want)
        rc, out, err = swc(["-c", "."], work)
        assert rc == 1 and out == b"", (rc, out, err)

        if args.bench:
            bench(exe, work)

    print("SWEAT_SWC_CLI92_TESTS_OK")


def bench(exe, work):
    wc = shutil.which("wc")
    if not wc:
        print("bench: reference wc not found, skipped")
        return
    big = work / "bench.log"
    big.write_bytes(b"2026-01-01 INFO svc service message status ok ms=42\n" * 400000)
    tsv = work / "bench.tsv"
    tsv.write_bytes(b"".join(b"%d\tname-%d\t%d\t%d\n" % (i, i, i * 3, i % 7)
                              for i in range(300000)))
    for label, cmd_args in [("log_lines", ["-l", "bench.log"]),
                            ("tsv_words", ["-w", "bench.tsv"]),
                            ("log_chars", ["-m", "bench.log"])]:
        medians = {}
        for tool in (str(exe), wc):
            samples = []
            for _ in range(9):
                start = time.perf_counter_ns()
                rc, out, err = run_cmd([tool, *cmd_args], cwd=work, timeout=120)
                assert rc == 0, (tool, cmd_args, err)
                samples.append((time.perf_counter_ns() - start) / 1e6)
            medians[tool] = statistics.median(samples)
        print(f"bench {label}: swc {medians[str(exe)]:.3f} ms, wc {medians[wc]:.3f} ms")


if __name__ == "__main__":
    main()
