"""Compare sawk's block reductions to awk, including cache and record boundaries."""

import argparse
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
ENV = dict(os.environ, LC_ALL="C")


def output(cmd, data):
    p = subprocess.run(cmd, input=data, capture_output=True, timeout=30, env=ENV)
    assert p.returncode == 0 and not p.stderr, (cmd, p.returncode, p.stderr)
    return sorted(p.stdout.splitlines())


def check(runner, directory):
    def compare(query, data, *opts):
        args = [*opts, query]
        expected = output(["awk", *args], data)
        actual = output([*runner, *args], data)
        assert actual == expected, (args, len(data), expected[:15], actual[:15])

    end = r' END {print "last",NR,FNR,NF,$1; for(k in a) printf "key %s %.2f\n",k,a[k]}'
    freq = '{for(i=1;i<=NF;i++) a[$i]++} END {print "i",i}' + end
    # Include every separator offset around a word boundary, trailing
    # empties, blank lines and a final field without a record terminator.
    rows = [b"", b",", b",,", b",\t, ", b",0,,9", b"only"]
    for width in range(33):
        rows.append(b"x" * width + b"," + b"y" * (32 - width) + b",")
    rows.append(b"last,,")
    mixed = b"\n".join(rows)
    for query in (freq, "{a[$1]++}" + end, "{a[$3]++}" + end,
                  "{n+=NF} END {print NR,NF,n}", "/x/ {n+=NF} END {print n}"):
        compare(query, mixed, "-F,")
        compare(query, mixed.replace(b"\n", b":"), "-F,", "-v", "RS=:")
        compare(query, mixed.replace(b",", b" \t "))
    # A field can span an entire word, end in the next one or be
    # followed by more whitespace than fits in a word. Include a missing
    # final field and newlines used as blanks under a custom RS.
    spaced = b"|".join(
        b" " * i + b"abc" + b"\t" * (1 + i) + b"d" * (i + 1) + b"\n42"
        for i in range(32)
    ) + b"||   |last"
    for query in (freq, "{n+=NF} END {print NR,FNR,NF,n}", "{a[$2]++}" + end):
        compare(query, spaced, "-v", "RS=|")
    compare("{n+=NF} END {print NR,NF,n}", b"one " + b"x" * 262145 + b" 3\n  last")

    compare(freq, b"one,two\n\n", "-F,")
    compare(freq, b"one,two\n", "-F,")
    compare(freq, b"\n", "-F,")
    compare(freq, b"", "-F,")
    # The fast array loop must preserve its initial accumulator, final
    # key and iteration order, even with a removed entry and numeric keys.
    small = b"".join(f"{i:03},{1 + i % 2}\n".encode() for i in range(20))
    for op in ("+=", "-=", "*="):
        compare('{a[$1]=$2} END {delete a["003"]; x=2; y=2; '
                f'for(k in a) {{x{op}a[k]}}; '
                f'for(j in a) {{last=j; y{op}a[j]}}; '
                'print x,y,(k==last),(a[k]==a[last])}', small, "-F,")
    compare('{a[$1]=$2} END {for(k in a) total+=a["004"]; print total}', small, "-F,")
    # Same first, middle and last eight and length guarantee probe collisions.
    # Other keys force direct map updates after the bounded cache fills.
    keys = [f"abcdefgh{i:04d}{'x'*20}ijklmnop" for i in range(35)] + [f"k{i}" for i in range(700)]
    rng = random.Random(7351)
    values = ["-2", "1", "", "+3", "-.25", "11.50", ".5", "2.", "1e2", "abc", "18x", " 5 ", "003"]
    records = []
    for i in range(40000):
        key = rng.choice(keys[:35] if i % 2 else keys)
        gap = "g" * rng.randrange(18)
        value = rng.choice(values)
        records.append(f"{key},{gap},{value},{i%11}")
    data = "\n".join(records).encode()
    literals = ",".join(f'a["{k}"]' for k in keys[:8])
    compare("{a[$1]++} END {print " + literals + "}", data, "-F,")
    # Dynamic reads must honor the exact bytes, including all middle
    # bytes of colliding long keys and keys spilled past the probe limit.
    compare('{a[$1]++} END {print a[k],a[$1],a["absent"]}', data,
            "-F,", "-v", "k=" + keys[34])
    collisions = ",".join(f'a["{k}" suffix]' for k in keys[:35])
    compare("{a[$1]++} END {print " + collisions + "}", data, "-F,")
    for query in (freq, '{a[$1]+=$3}' + end, '{a[$4]+=$3}' + end,
                  '/^abc/ {a[$1]+=$3}' + end, '{a[$1]++}' + end,
                  'BEGIN {a["k5"]=10} {a[$1]+=$4}' + end):
        compare(query, data, "-F,")
    # Verify restoration of a prior file's counters when the reader resets.
    first = directory / "first"
    second = directory / "second"
    first.write_bytes(data[:40000])
    second.write_bytes(data[40000:80000])
    for query in (freq, "{a[$1]+=$3}" + end):
        args = ["-F,", query, first, second]
        assert output([*runner, *args], b"") == output(["awk", *args], b"")
    # Exceed both tables and the maximum retained key width. Adding one
    # to 2^53 loses that unit, so regrouping by block or file changes sums.
    large = [f"warehouse-{i}" for i in range(17000)] + ["x" * 257]
    first.write_text("".join(f"{k},,9007199254740992\n" for k in large))
    second.write_text("".join(f"{k},,{v}\n" for v in ("1", "-9007199254740992", ".25")
                              for k in large))
    body = "{a[$1]+=$3}"
    # Exercise the last-file packed index, including mixed key widths,
    # a numeric spelling, an empty key and entries beyond its size cap.
    widths = ["q" * n for n in (0, 1, 7, 8, 9, 15, 16, 17, 255, 256, 257)] + ["0001"]
    varied = large + widths
    raw = "".join(f"{k},,{i % 19 + 1}\n" for i, k in enumerate(varied)).encode() * 2
    for k in ("warehouse-0", "warehouse-16999", "absent", *widths):
        compare(body + ' END {print a[k],a[$1],a["0001"],a["1"]}', raw, "-F,", "-v", "k=" + k)
    for finish in ('a[k]++; print a[k]', 'delete a[k]; print a[k]',
                   'a[k]+=7; print a[k]', 'gsub(/1/,"a",a[k]); print a[k]'):
        compare(body + ' END {' + finish + '}', raw, "-F,", "-v", "k=warehouse-1234")
    for query in (
        body + ' END {print a["warehouse-1"],a["warehouse-9999"],a["warehouse-16999"]}',
        body + ' END {k="warehouse-9999"; print a[k],a["warehouse-2"]}',
        body + ' END {print ("warehouse-9999" in a),a["warehouse-2"]}',
        body + ' END {print length(a),a["warehouse-2"]}',
        body + ' END {for(k in a) t+=a[k]; print t,a["warehouse-2"]}',
        'function readkey(x){return x["warehouse-9999"]} ' + body
        + ' END {print readkey(a),a["warehouse-2"]}',
    ):
        args = ["-F,", query, first, second]
        assert output([*runner, *args], b"") == output(["awk", *args], b""), query
    giant = b"x" * (1 << 19)
    compare("{a[$1]+=$3}" + end, giant + b",,2\n" + giant + b",,4", "-F,")
    for delim in ("-", "+", ".", "0", "|"):
        text = "\n".join(delim.join(["key", "test", "42", "1"]) for _ in range(3))
        compare("{a[$1]+=$3}" + end, text.encode(), "-F" + delim)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    p.add_argument("--aarch64", action="store_true")
    opts = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-reduce-") as tmp:
        directory = Path(tmp)
        exe = directory / "sawk"
        targets = [([], []), ([], ["--release", "--strip"])]
        if opts.aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if not qemu:
                p.error("QEMU required with --aarch64")
            targets.append(([qemu], ["--release", "--target", "aarch64-linux"]))
        for prefix, flags in targets:
            subprocess.run([opts.compiler.resolve(), "build", ROOT / "apps/sawk", "--no-cache",
                            "--human", "-o", exe, *flags], check=True, timeout=60)
            check([*prefix, exe], directory)
    print("sawk reduction, delimiter, cache collision and block boundary checks passed")


if __name__ == "__main__":
    main()
