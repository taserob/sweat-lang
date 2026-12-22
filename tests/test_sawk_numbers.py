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

    # The interpreter and the batch filter share comparisons. Check each
    # ordering independently, including a numeric field's original spelling.
    data = b"2,a\n010,b\n12,c"
    table = b"1 1 0 1 0 0\n0 1 1 0 1 0\n0 0 0 1 1 1\n"
    for query, expected in (
        ('{print ($1<10),($1<=10),($1==10),($1!=10),($1>=10),($1>10)}', table),
        ('{print ($2<"b"),($2<="b"),($2=="b"),($2!="b"),($2>="b"),($2>"b")}', table),
        ('{print ($1=="010"),($1==10),(($1+0)=="10"),("10">$1)}',
         b"0 0 0 0\n1 1 1 1\n0 0 0 0\n"),
        # Regex slots, membership and short-circuiting must remain distinct.
        ('BEGIN {seen["b"]=1} {print ($2 in seen),($2~/a/),($2!~/c/),(++n==2 || ++m>0)}'
         ' END {print n,m}', b"0 1 1 1\n1 0 1 1\n0 0 0 1\n3 2\n"),
        # Numeric loop lowering reverses the operands of > and >=.
        ('BEGIN {for(i=0;i<3;i++) print (i<1)+2*(i<=1)+4*(i==1)+8*(i!=1)+16*(i>=1)+32*(i>1)}',
         b"11\n22\n56\n"),
    ):
        result = subprocess.run([exe, "-F,", query], input=data, capture_output=True,
                                check=True, timeout=15)
        assert not result.stderr and result.stdout == expected, (query, result)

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

    # Truncating int() must not clamp finite values beyond the signed word
    # range; those binary64 magnitudes are already integral.
    result = subprocess.run([exe, '{print int($1)}'], input=b"18446744073709551616\n-18446744073709551616\n9007199254740992\n",
                            capture_output=True, check=True, timeout=15)
    assert not result.stderr and result.stdout == (
        b"18446744073709551616\n-18446744073709551616\n9007199254740992\n"), result
    result = subprocess.run([exe, 'BEGIN {print int(1e19), int(-1e20), int(1e23)}'],
                            capture_output=True, check=True, timeout=15)
    assert not result.stderr and result.stdout == (
        b"10000000000000000000 -100000000000000000000 99999999999999991611392\n"), result

    # Exercise full and partial batches, including an unterminated tail.
    # Reordering a sum or combining partial totals changes cancellation
    # around 2**53. A row outside the predicate must leave variables unset.
    series = [b"9007199254740992", b"1", b"-9007199254740992", b"0.25"] * 33
    for n in (0, 1, 63, 64, 65, 129):
        compare("{s+=$1*1; t-=$1/2} END {print s,t,NR,FNR,NF,$0}",
                b"\n".join(series[:n]), "-F,")
    for query in ("{s+=($3+1)*($3-1)%97; n++} END {print s,n}",
                  "$3 >= 2 {s+=$3; t+=$3*$3} END {print s,t,NR,NF,$0}",
                  "$2 < 10 {s+=(-$3+1)/7} END {print s}",
                  "$2 == 999 {s+=1/$3} END {print s,NR}",
                  "BEGIN {x=3} {s+=$3*x; n+=x} END {print s,n,x}"):
        compare(query, data, "-F,")
        compare(query, data.replace(b",", b" \t"))
    # A scalar read before or after its update, repeated writes, and
    # self-references require evaluating the statements one row at a time.
    small = b"1\n2\n3\n" * 24 + b"4"
    for action in ("s+=$1; t+=s", "t+=s; s+=$1", "s+=$1; s*=0.5",
                   "s+=$1-s", "s+=$1; t+=s*$1", "s*=$1; t/=$1; u%=$1"):
        compare("BEGIN {s=7; t=9; u=13} {" + action + "} END {print s,t,u}", small)
    for op in ("/", "%"):
        query = "{s+=1" + op + "$1} END {print s}"
        compare(query, small)
        failed = subprocess.run([exe, query], input=small + b"\n0", capture_output=True, timeout=15)
        assert failed.returncode == 2 and b"division by zero" in failed.stderr, failed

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

    # Projected pairs can test a later field without restarting the scan.
    # Check missing and empty fields, false prefix/suffix hits, embedded
    # separators, both sides of a packed word, and a match at offset zero.
    state = " END {print NR,FNR,NF,$0}"
    for key in ("", "x", "ab", "abcdefg", "abcdefgh", "abcdefghi", "a,b"):
        for col in (4, 7):
            values = [key, key + "!", key[:1] + "!" + key[-1:], "", key]
            rows = [key, "short", "", "a,b,003"] + [
                ",".join(["name", "z", "003"] + [""] * (col - 4) + [value]) for value in values]
            data = "\n".join(rows).encode()
            compare(f'${col} == "{key}" {{print $1,$3}}' + state, data, "-F,")
            compare(f'${col} != "{key}" {{printf "%s:%d|",$1,$3}}' + state,
                    data.replace(b"\n", b";"), "-F,", "-v", "RS=;")

    # Exercise every blank/nonblank pattern in a word, with fields
    # starting and ending on either side of a word boundary. A lookahead
    # into the next record must never fill a missing column.
    words = []
    for mask in range(256):
        row = bytes(9 if mask & (1 << bit) else 49 for bit in range(8))
        words.append(b" " * (mask % 8) + row + b"  2\t33")
    words.extend((b"", b" " * 17, b"x" * 31 + b"\t-7 9", b"\xc3\xa9 1 2", b"end 4"))
    for query in ("{s+=$3} END {print s,NR,FNR,NF,$0}",
                  "{print $1,$3}", "{print $5,$2,$2,$0}", "$3>=3 {print $2}"):
        compare(query, b"\n".join(words))
        compare(query, b"|".join(words).replace(b"  ", b"\n "), "-v", "RS=|")

    # Check each byte at every word offset. High bytes, including the
    # upper-half counterparts of space, LF and tab, are field data.
    lanes = b"|".join(b"x" * i + bytes([c]) + b"y " + b"a" * (8 - i)
                      for i in range(8) for c in range(256))
    compare("{print $1,$2,$3}", lanes, "-v", "RS=|")
    compare("{n+=NF} END {print n,NR,NF}", lanes, "-v", "RS=|")

    # Complete and partial words can contain multiple literal separators.
    # Long gaps between them also exercise the bounded search fallback.
    wide_gap = b"key|" + b"x" * 180 + b"||||42\n"
    mixed = b"a|||||11\nb||3\n\n" + wide_gap + b"c|||||3.5"
    for query in ("{s+=$6} END {print s,NR,NF,$0}", "$6>=9 {s+=$6} END {print s}"):
        compare(query, mixed, "-F|")

    # A whole block without a candidate must still update the final record
    # and counters, including an empty or unterminated last record.
    skipped = (b"x" * 1024 + b",a,b,no\n") * 260
    for tail in (b"", b"\n", b"end,a,b,no", b"end,a,b,yes"):
        compare('$4 == "yes" {print $1,$3}' + state, skipped + tail, "-F,")

    # Keep the numeric field across a block refill and across reader growth.
    wide = b"x" * 262136 + b",b,-212.75\n" + b"z" * 262145 + b",b,+71\nx,b,4"
    compare("{s+=$3} END {print s,NR,NF,$1}", wide, "-F,")
    compare("{s+=$3; t+=$3*$3} END {print s,t,NR,NF,$1}", wide, "-F,")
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
