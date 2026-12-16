"""Check sawk's column scanner against its ordinary field evaluator."""

import argparse
from pathlib import Path
import random
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def check(exe):
    def compare(query, data, *args):
        def run(program):
            result = subprocess.run([exe, *args, program], input=data, capture_output=True,
                                    check=True, timeout=15)
            assert not result.stderr, (query, result.stderr)
            return result.stdout

        # A second record rule disables single-rule lowering without touching state.
        expected = run("0 {print 0} " + query)
        got = run(query)
        assert expected == got, (query, args, len(data), expected[:128], got[:128])

    rng = random.Random(906)
    fields = [b"", b"-", b"+", b".", b"-.5", b"+.5", b"-.", b"-10", b"20.", b"003",
              b"99x", b"3.4.5", b"4e2", b"+2.5E-2", b"3e-", b" +3 ", b"3.5\r",
              b"9", b"x", b"0010", b"000000000000000000000000000001.25"]
    rows = [b"", b"only", b"x,4", b"q,2,", b"longer,3,2,3"]
    for width in range(34):
        rows.extend(b"x" * width + b"," + str(rng.randrange(30)).encode() + b"," + v
                    for v in fields)
    rows.append(b"end,4,2.5")
    data = b"\n".join(rows)
    for query in ("{s+=$3} END {print s,NR,NF,$1}",
                  "$3 >= 3 {s+=$3} END {print s}",
                  "$3 < 10 {s+=$2} END {print s}",
                  "$3 < 10 {print $0} END {print NR,FNR,NF,$0}",
                  "$3 == 3 {print $0}", "$3 != 10 {print $0}",
                  "$3 > 0 {print $0}", "$3 <= 3 {print $0}",
                  '$3 == "x" {print $0}', '$3 != "003" {print $0}',
                  "$0 >= 3 {print $0}"):
        compare(query, data, "-F,")
        compare(query, data.replace(b"\n", b"|"), "-F,", "-v", "RS=|")
        compare(query, data.replace(b",", b" \t"))
        compare(query, data.replace(b",", b"9"), "-F9")

    # Lookahead can see extra separators in the next row. Include empty
    # fields and several separators in the same word as the selected one.
    dense = b"1\n,2\n,,3\n,,,4\n,,,,5\n,,,,,6\n,,,,,,7\n,,,,,,,8\n,,,,,,,,9"
    for col in range(1, 11):
        query = f"${col} >= 1 {{print $0}} END {{print NR,FNR,NF,$0}}"
        compare(query, dense, "-F,")
        compare(query, dense.replace(b"\n", b"|"), "-F,", "-v", "RS=|", "-v", "ORS=|")

    # One matching run spans multiple reader and writer blocks. A rejected
    # final row must remain visible to END. A matching final row gets ORS.
    run = (b"x" * 1024 + b",b,4\n") * 520
    for tail in (b"x,b,7", b"x,b,70", b"x,b,8\n", b""):
        compare("$3 < 10 {print $0} END {print NR,FNR,NF,$0}",
                b"x,b,11\n" + run + tail, "-F,")

    # Keep the numeric field across a block refill and across reader growth.
    wide = b"x" * 262136 + b",b,-212.75\n" + b"z" * 262145 + b",b,+71\nx,b,4"
    compare("{s+=$3} END {print s,NR,NF,$1}", wide, "-F,")
    compare("$3 >= 3 {s+=$3} END {print s}", wide, "-F,")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sawk-numbers-") as tmp:
        exe = Path(tmp) / "sawk"
        for flags in (["--no-opt"], ["--release", "--strip"]):
            subprocess.run([opts.compiler.resolve(), "build", ROOT / "apps/sawk",
                            "--human", "--no-cache", "-o", exe, *flags], check=True, timeout=60)
            check(exe)
    print("sawk numeric column, predicate and record boundary checks passed")


if __name__ == "__main__":
    main()
