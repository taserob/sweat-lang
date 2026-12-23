#!/usr/bin/env python3
"""Check sawk's batched field and record number comparisons.

Builds apps/sawk and checks exact stdout for general conjunction
patterns (field and NR/FNR atoms, flipped comparisons, string and
numeric literals, any variable names), malformed/short/non-numeric
fields, and fallback shapes that must keep interpreter semantics
(disjunctions, calls, $NF, variable field indexes, multiple rules).
Expected values were cross-checked against system awk.

Usage: python3 -B tests/test_sawk_predicates.py [--compiler PATH]
"""

import argparse
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Tricky rows: exponent-form and space-prefixed numerics count as 500;
# "500x", "abc", "-500", a missing trailing field do not.
CSV = """id,region,bytes,ms,status
1,ap-south,78134,134,200
2,eu-central,99503,1503,500
3,ap-south,500,10,5e2
4,ap-south,500,10,500x
5,ap-south,500,10
6,ap-south,500,10,abc
7,ap-south,500,10,-500
8,ap-south,500,10, 500
9,ap-south,500,10,500
"""

TSV = "1\ta\t10\n2\tb\t20\n3\tc\t12\n"
WS = "a 500\nb 200\nc 500\n"

# (name, args, files, stdin, expected stdout)
CASES = [
    ("csv_errors shape, general var name",
     ["-F,", "NR>1 && $5==500 {total_count++} END{print total_count}"],
     {"in.csv": CSV}, None, "4\n"),
    ("hits += 1 form",
     ["-F,", "NR>1 && $5==500 {hits += 1} END{print hits}"],
     {"in.csv": CSV}, None, "4\n"),
    ("flipped comparisons",
     ["-F,", "500==$5 && 1<NR {n++} END{print n}"],
     {"in.csv": CSV}, None, "4\n"),
    ("string equality atom",
     ["-F,", 'NR>1 && $2=="ap-south" {n++} END{print n}'],
     {"in.csv": CSV}, None, "8\n"),
    ("string inequality via numeric field",
     ["-F,", "$5!=500 {n++} END{print n}"],
     {"in.csv": CSV}, None, "6\n"),
    ("less-than with text/missing/negative fields",
     ["-F,", "$5<500 {n++} END{print n}"],
     {"in.csv": CSV}, None, "3\n"),
    ("three-atom conjunction",
     ["-F,", "NR>1 && $5>=500 && $3<100000 {n++} END{print n}"],
     {"in.csv": CSV}, None, "6\n"),
    ("sum on predicate column",
     ["-F,", "$5==500 {s+=$5} END{print s}"],
     {"in.csv": CSV}, None, "2000\n"),
    ("sum on other column",
     ["-F,", "NR>1 && $5==500 {s+=$3} END{print s}"],
     {"in.csv": CSV}, None, "101003\n"),
    ("no match prints empty",
     ["-F,", "NR>1 && $5==99999 {n++} END{print n}"],
     {"in.csv": CSV}, None, "\n"),
    ("END printf form",
     ["-F,", 'NR>1 && $5==500 {n++} END{printf "%d\\n", n}'],
     {"in.csv": CSV}, None, "4\n"),
    ("FNR across two files",
     ["-F,", "FNR>1 && $2==500 {n++} END{print n}"],
     {"a.csv": "x,500\ny,200\n", "b.csv": "x,500\ny,500\n"}, None, "1\n"),
    ("default FS whitespace fields",
     ["$2==500 {n++} END{print n}"],
     {"in.txt": WS}, None, "2\n"),
    ("tsv_sum retained",
     ["-F", "\t", '{s+=$3} END{printf "%.0f\\n", s}'],
     {"in.tsv": TSV}, None, "42\n"),
    ("empty input",
     ["-F,", "NR>1 && $5==500 {n++} END{print n}"],
     {"in.csv": ""}, None, "\n"),
    ("stdin input",
     ["-F,", "NR>1 && $5==500 {n++} END{print n}"],
     {}, CSV, "4\n"),
    # Fallback shapes: correct interpreter results, no fast path.
    ("fallback disjunction",
     ["-F,", "$5==500 || $5==200 {n++} END{print n}"],
     {"in.csv": CSV}, None, "5\n"),
    ("fallback function call in condition",
     ["-F,", "length($2)>4 && $5==500 {n++} END{print n}"],
     {"in.csv": CSV}, None, "4\n"),
    ("fallback $NF atom",
     ["-F,", "$NF==500 {n++} END{print n}"],
     {"in.csv": CSV}, None, "4\n"),
    ("fallback variable field index",
     ["-F,", "$(1+4)==500 {n++} END{print n}"],
     {"in.csv": CSV}, None, "4\n"),
    ("fallback multiple main rules",
     ["-F,", "$5==500 {n++} $2==\"ap-south\" {m++} END{print n, m}"],
     {"in.csv": CSV}, None, "4 8\n"),
    ("fallback string ordering comparison",
     ["-F,", '$2<"c" {n++} END{print n}'],
     {"in.csv": CSV}, None, "8\n"),
    ("BEGIN numeric init feeds counter",
     ["-F,", "BEGIN{n=5} NR>1 && $5==500 {n++} END{print n}"],
     {"in.csv": CSV}, None, "9\n"),
    ("BEGIN string init no match stays string",
     ["-F,", 'BEGIN{n="x"} NR>1 && $5==99999 {n++} END{print n}'],
     {"in.csv": CSV}, None, "x\n"),
    ("NR mutation in action falls back",
     ["-F,", "NR>1 && $5==500 {NR++} END{print NR}"],
     {"in.csv": CSV}, None, "14\n"),
]

# Deep conjunctions exceed the fast-path atom/depth caps and must
# still produce interpreter-correct results via the fallback.
CASES.append((
    "deep conjunction fallback",
    ["-F,", " && ".join(["$5==500"] * 40) + " {n++} END{print n}"],
    {"in.csv": CSV}, None, "4\n",
))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sawk92-", dir=ROOT / "build") as directory:
        work = Path(directory)
        exe = work / "sawk92"
        result = subprocess.run(
            [str(compiler), "build", ROOT / "apps" / "sawk",
             "--release", "--strip", "--no-cache", "-o", exe],
            capture_output=True, text=True, timeout=300)
        assert result.returncode == 0, result.stdout + result.stderr
        for name, argv, files, stdin, expected in CASES:
            # Fresh dir per case so same-named files stay independent.
            run_dir = work / ("case-" + name.replace(" ", "-").replace("/", "-"))
            run_dir.mkdir()
            real_paths = []
            for fname, content in files.items():
                p = run_dir / fname
                p.write_text(content)
                real_paths.append(str(p))
            proc = subprocess.run(
                [str(exe), *argv, *real_paths],
                input=stdin, capture_output=True, text=True, timeout=30,
                cwd=run_dir)
            assert proc.returncode == 0, (name, proc.stderr)
            assert proc.stdout == expected, (
                "%s: got %r want %r (argv=%s)" % (name, proc.stdout, expected, argv))
            print("[PASS] %s" % name)
    print("SAWK_CLI92_TESTS_OK")


if __name__ == "__main__":
    main()
