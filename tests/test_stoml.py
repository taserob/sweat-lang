#!/usr/bin/env python3
"""stoml tests: tomllib differential for to-json, comment-preserving edits.

Requires build/stoml (see apps/stoml/README.md). Python standard
library only (tomllib is the oracle for to-json conversion).
"""

import datetime
import json
import math
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "build" / "stoml"

CHECKS = 0


def run(args, inp=None, cwd=None):
    p = subprocess.run([str(BIN), *args], input=inp, capture_output=True,
                       text=True, cwd=cwd)
    return p.returncode, p.stdout, p.stderr


def ok(args, inp=None, cwd=None):
    global CHECKS
    CHECKS += 1
    rc, out, err = run(args, inp, cwd)
    assert rc == 0, (args, rc, out, err)
    return out


def fails(args, inp=None, cwd=None, code=1):
    global CHECKS
    CHECKS += 1
    rc, out, err = run(args, inp, cwd)
    assert rc == code, (args, rc, out, err)
    return out, err


def eq(got, want, label):
    global CHECKS
    CHECKS += 1
    assert got == want, (label, got, want)


def frac_trim(s):
    return re.sub(r"(\.\d*?)0+(?=(?:[Zz]|[+-]\d\d:\d\d)?$)", r"\1",
                  re.sub(r"\.0+(?=(?:[Zz]|[+-]\d\d:\d\d)?$)", "",
                         s)) if "." in s else s


def norm(x):
    """Normalize tomllib values and stoml JSON output for comparison."""
    if isinstance(x, dict):
        return {k: norm(v) for k, v in x.items()}
    if isinstance(x, list):
        return [norm(v) for v in x]
    if isinstance(x, float):
        if math.isnan(x):
            return "NaN"
        if math.isinf(x):
            return "Infinity" if x > 0 else "-Infinity"
        return x
    if isinstance(x, datetime.datetime):
        return ("dt", frac_trim(x.isoformat().replace("+00:00", "Z")))
    if isinstance(x, (datetime.date, datetime.time)):
        return ("dt", frac_trim(x.isoformat()))
    if isinstance(x, str):
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}([Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d\d:\d\d)?)?", x):
            return ("dt", frac_trim(x.replace(" ", "T").replace("t", "T").replace("z", "Z")))
        if re.fullmatch(r"\d{2}:\d{2}:\d{2}(\.\d+)?", x):
            return ("dt", frac_trim(x))
    return x


def to_json(doc):
    return json.loads(ok(["to-json"], doc))


def check_to_json(doc, label):
    import tomllib
    want = norm(tomllib.loads(doc))
    got = norm(to_json(doc))
    eq(got, want, label)


RICH = r'''
# leading comment
title = "TOML Example"
bare-key_1 = "v"
"quoted key" = "qv"
'another.key' = 9
count = 42
neg = -17
plus = +99
hex = 0xDEAD_BEEF
oct = 0o755
bin = 0b1010
big = 1_000_000
maxint = 9223372036854775807
minint = -9223372036854775808
pi = 3.14159
exp = 5e22
small = -2E-2
half = 6.626e-34
inf = inf
ninf = -inf
nan = nan
yes = true
no = false
esc = "tab\t nl\n quote\" uni: é \U0001F600"
lit = 'C:\path\to\file'
multi = """
first
second"""
multi2 = __SQ3__lit
multi__SQ3__
cont = """
a \
  b"""
when = 1979-05-27T07:32:00Z
when2 = 1979-05-27 07:32:00.999-08:00
when3 = 1979-05-27t07:32:00z
localdt = 1979-05-27T07:32:00
day = 1979-05-27
clock = 07:32:00.5
arr = [1, "two", 3.0, true, [5, 6], {x = 1}, 1979-05-27]
empty_arr = []
inline = {a = 1, b = {c = "deep"}, "d.e" = 2}
empty_inline = {}

[owner]
name = "Tom"
dob = 1979-05-27T07:32:00Z
tags = [
  "a", # comment inside array
  "b",
]

[database.settings]
x = 1
y = 2
ports = [8000, 8001]

[[products]]
name = "Hammer"
sku = 738594937

[[products]]
name = "Nail"
sku = 284758393
color = "gray"

[[fruits]]
name = "apple"
[fruits.physical]
color = "red"
shape = "round"
[[fruits.varieties]]
name = "red delicious"
[[fruits.varieties]]
name = "granny smith"

[[fruits]]
name = "banana"
[[fruits.varieties]]
name = "plantain"
'''.replace("__SQ3__", "'''")

EDIT_DOC = '''# header comment
title = "old"   # keep me
count=42

# section comment
[owner]
name = "Tom" # owner name
age = 30

[database]
ports = [
  8000, # first
  8001,
]
enabled = true
'''


def main():
    assert BIN.is_file(), f"missing {BIN}; build apps/stoml first"
    import tomllib

    # to-json differential against tomllib.
    check_to_json(RICH, "rich document")
    check_to_json("", "empty")
    check_to_json("# only a comment\n", "comment only")
    check_to_json('a.b.c = 1\na.b.d = 2\nx = [{y = [true]}]\n', "dotted + nested")
    check_to_json('[a]\nb = 1\n[a.c]\nd = 2\n', "super-table defined later is invalid below")
    # (the previous case must actually fail; verify separately)
    fails(["check"], '[a]\nb = 1\n[a.c]\nd = 2\n[a]\n')
    check_to_json('[a.b]\nx = 1\n[a]\ny = 2\n', "out-of-order super-table")
    check_to_json('s = """x"y"""\nt = \'\'\'a\'b\'\'\'\n', "quotes in multiline")

    # get.
    eq(ok(["get", "title"], RICH), '"TOML Example"\n', "get default quoted")
    eq(ok(["get", "-r", "title"], RICH), "TOML Example\n", "get -r bare")
    eq(ok(["get", "--raw", "title"], RICH), "TOML Example\n", "get --raw")
    eq(ok(["get", "--json", "title"], RICH), '"TOML Example"\n', "get --json string")
    eq(ok(["get", "--json", "count"], RICH), "42\n", "get --json int")
    eq(ok(["get", "count"], RICH), "42\n", "get int")
    eq(ok(["get", "when"], RICH), "1979-05-27T07:32:00Z\n", "get datetime")
    eq(ok(["get", "database.settings.x"], RICH), "1\n", "get dotted section")
    eq(ok(["get", "products[1].name"], RICH), '"Nail"\n', "get array index")
    eq(ok(["get", 'inline."d.e"'], RICH), "2\n", "get quoted component")
    eq(ok(["get", "fruits[0].varieties[1].name"], RICH), '"granny smith"\n', "get nested aot")
    eq(ok(["get", "--json", "inline.b"], RICH), '{"c":"deep"}\n', "get --json table")
    fails(["get", "missing"], RICH)
    fails(["get", "owner.missing"], RICH)
    fails(["get", "products[9].name"], RICH)
    fails(["get", "title", "nonexistent-file-xyz.toml"])

    # check: valid passes silently.
    eq(ok(["check"], RICH), "", "check rich")
    eq(ok(["check"], ""), "", "check empty")
    # check: invalid documents rejected with line:col on stderr.
    invalid = [
        "a = 1\na = 2\n",                      # duplicate key
        "[t]\na = 1\n[t]\nb = 2\n",            # duplicate table
        'a = "\\x"\n',                         # invalid escape
        'a = "\\u00G0"\n',                     # invalid unicode escape
        'a = "unclosed\n',                     # unclosed string
        "a = 'unclosed\n",                     # unclosed literal
        "a = [1, 2\n",                         # unclosed array
        "a = {x = 1\n",                        # unclosed inline table
        "[abc\na = 1\n",                       # unclosed table header
        "a = 01\n",                            # leading zero
        "a = 1__2\n",                          # bad underscore
        "a = 0x\n",                            # empty hex
        "a = 1.\n",                            # trailing dot float
        "a = 2023-02-29\n",                    # invalid date (not leap)
        "a = 2023-13-01\n",                    # month 13
        "a = 25:00:00\n",                      # hour 25
        "a = 12:60:00\n",                      # minute 60
        "a = 1\na.b = 2\n",                    # scalar then dotted
        "a.b = 1\na = 2\n",                    # dotted then scalar
        "a.b = 1\n[a]\n",                      # dotted then header
        "a = {x = 1, x = 2}\n",                # duplicate in inline
        "a = tru\n",                           # bad bool
        "a 1\n",                               # missing =
        "a = \n",                              # missing value
        "[a]\nb = 1\n[[a]]\n",                 # table then array-table
        "a = [1 2]\n",                         # missing comma
    ]
    # Integer overflow: TOML ints are signed 64-bit; stoml rejects even
    # though Python's tomllib (arbitrary precision) accepts it.
    fails(["check"], "a = 9223372036854775808\n")
    fails(["check"], "a = -9223372036854775809\n")
    for doc in invalid:
        _, err = fails(["check"], doc)
        assert re.search(r":\d+:\d+: ", err), (doc, err)
        # tomllib agrees these are invalid (except ones it accepts as
        # 1.1 extensions — none expected in this list).
        try:
            tomllib.loads(doc)
            raise AssertionError(("tomllib accepted invalid doc", doc))
        except tomllib.TOMLDecodeError:
            pass

    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "doc.toml"
        f.write_text(EDIT_DOC)

        # set: replace in place, comments/order preserved (stdout mode).
        out = ok(["set", "title", '"new"', str(f)])
        eq(out, EDIT_DOC.replace('title = "old"', 'title = "new"'), "set replace preserves comment")
        eq(f.read_text(), EDIT_DOC, "set without -i leaves file")

        # set -i: atomic, exact expected content, no temp leftovers.
        ok(["set", "-i", "owner.age", "31", str(f)])
        want = EDIT_DOC.replace("age = 30", "age = 31")
        eq(f.read_text(), want, "set -i owner.age")
        eq(sorted(p.name for p in Path(td).iterdir()), ["doc.toml"], "no temp leftovers")

        # set: insert into existing section, after its last key.
        out = ok(["set", "owner.city", '"NYC"', str(f)])
        eq(out, want.replace("age = 31\n", 'age = 31\ncity = "NYC"\n'), "set inserts into section")

        # set: new section appended at EOF.
        out = ok(["set", "cache.ttl", "300", str(f)])
        assert out.endswith("[cache]\nttl = 300\n"), out
        eq(ok(["get", "cache.ttl"], out), "300\n", "new section readable")

        # set: --string forces quoting.
        out = ok(["set", "--string", "count", "hello", str(f)])
        eq(out, want.replace("count=42", 'count="hello"'), "set --string")

        # set: root key insert before first header block content.
        out = ok(["set", "fresh", "[1, 2]", str(f)])
        assert "fresh = [1, 2]\n" in out, out
        eq(ok(["get", "fresh"], out), "[1, 2]\n", "set array value")

        # set: dotted sibling and inline table edits.
        out = ok(["set", "a.c", "2"], "a.b = 1\n")
        eq(out, "a.b = 1\na.c = 2\n", "set dotted sibling")
        out = ok(["set", "p.z", "3"], "p = {x = 1, y = 2}\n")
        eq(out, "p = {x = 1, y = 2, z = 3}\n", "set inline insert")
        out = ok(["set", "p.x", "9"], "p = {x = 1, y = 2}\n")
        eq(out, "p = {x = 9, y = 2}\n", "set inline replace")
        out = ok(["set", "items[1].name", '"x"'],
                 "[[items]]\nid = 1\n[[items]]\nid = 2\n")
        eq(out, '[[items]]\nid = 1\n[[items]]\nid = 2\nname = "x"\n', "set array-table elem")
        fails(["set", "a.b", "2"], "a = 1\n")          # into scalar
        fails(["set", "a", "not a value!!"], "a = 1\n")  # invalid value text

        # del: comment-preserving removals.
        out = ok(["del", "owner.age"], EDIT_DOC)
        eq(out, EDIT_DOC.replace("age = 30\n", ""), "del section key")
        out = ok(["del", "database.ports"], EDIT_DOC)
        assert "ports" not in out and "# first" not in out, out
        eq(ok(["get", "database.enabled"], out), "true\n", "del leaves siblings")
        out = ok(["del", "p.y"], "p = {x = 1, y = 2, z = 3}\n")
        eq(out, "p = {x = 1, z = 3}\n", "del inline middle")
        out = ok(["del", "p.x"], "p = {x = 1, y = 2}\n")
        eq(out, "p = {y = 2}\n", "del inline first")
        fails(["del", "owner.missing"], EDIT_DOC)
        f.write_text(EDIT_DOC)
        ok(["del", "-i", "title", str(f)])
        eq(f.read_text(), EDIT_DOC.replace('title = "old"   # keep me\n', ""), "del -i")

        # fmt: canonical spacing, comments preserved, idempotent.
        messy = "# top\na=1   \n  b   =   [ 1,2 ] # tail\n[tbl ]\n c =2\n\n\n[tbl.sub]\nx=  3\n"
        want_fmt = "# top\na = 1\nb = [ 1,2 ]  # tail\n[tbl]\nc = 2\n\n\n[tbl.sub]\nx = 3\n"
        eq(ok(["fmt"], messy), want_fmt, "fmt canonical")
        eq(ok(["fmt"], want_fmt), want_fmt, "fmt idempotent")
        fails(["fmt", "--check"], messy)
        eq(ok(["fmt", "--check"], want_fmt), "", "fmt --check clean")
        f.write_text(messy)
        ok(["fmt", "-i", str(f)])
        eq(f.read_text(), want_fmt, "fmt -i")
        # multiline string content (incl trailing spaces) untouched.
        ml = 's = """\na   \n  b  \n"""\nk=1\n'
        eq(ok(["fmt"], ml), 's = """\na   \n  b  \n"""\nk = 1\n', "fmt preserves multiline string")
        fails(["fmt"], "a = [1,\n")  # invalid input rejected

        # file-based check/to-json/get.
        f.write_text(RICH)
        eq(ok(["check", str(f)]), "", "check file")
        eq(norm(json.loads(ok(["to-json", str(f)]))), norm(tomllib.loads(RICH)), "to-json file")
        eq(ok(["get", "owner.name", str(f)]), '"Tom"\n', "get file")
        fails(["check", str(Path(td) / "missing.toml")])

    # CLI surface.
    eq(ok(["--version"]), "stoml 0.1.0\n", "version")
    assert "Usage:" in ok(["--help"])
    fails([], None, None, code=2)
    fails(["frobnicate"], None, None, code=2)
    fails(["get", "--bogus", "a"], "a = 1\n", None, code=2)
    fails(["fmt", "--json"], "a = 1\n", None, code=2)
    fails(["set", "onlykey"], "a = 1\n", None, code=2)
    fails(["get"], "a = 1\n", None, code=2)
    fails(["check", "a.toml", "b.toml"], None, None, code=2)
    fails(["set", "-i", "a", "1"], "a = 0\n")  # -i without file
    # stdin via explicit '-'.
    eq(ok(["get", "a", "-"], "a = 7\n"), "7\n", "stdin dash")

    print(f"stoml tests passed ({CHECKS} checks)")


if __name__ == "__main__":
    main()
