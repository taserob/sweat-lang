"""Differential checks and optional same-machine timings for the native CLI apps."""
import argparse
import json
import os
import random
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {"sfd": "fd", "sdu": "du", "sjq": "jq", "sawk": "awk"}
FILTER = "select(.status >= 400) | {id: .user.id, path, ms}"
SUM = "{ s += $3 } END { print s }"


# Locally authored exercises for the workload categories in the three
# https://blood-lang.org/bawk chart tabs. The page publishes the labels and
# timings, not the complete programs or input generator.
AWK_CASES = {
    "sum column": SUM,
    "print first": "{print $1}",
    "count by key": '{a[$1]++} END {print a["item4"]}',
    "regex filter": '/^item[24],/ {n++} END {print n}',
    "literal filter": '/alpha/ {n++} END {print n}',
    "field projection": "{print $1,$3}",
    "formatted printf": r'{printf "%s:%d\n",$1,$3}',
    "word frequency": '{for (i=1;i<=NF;i++) freq[$i]++} END {print freq["alpha"],freq["beta"]}',
    "global substitution": '{gsub(/alpha/,"omega"); print}',
    "CSV sum and filter": '$3 >= 50 {sum += $3} END {print sum}',
    "sum2": '{sum += $3 * $3} END {print sum}',
    "filter": '$3 < 10 {print $0}',
    "select": '$4 == "delta" {print $1,$3}',
    "groupby": '{sum[$1] += $3} END {print sum["item1"],sum["item2"]}',
    "complex_sum": '{sum += ($3 + 1) * ($3 - 1) % 97} END {print sum}',
    "stat_2": '{s+=$3; ss+=$3*$3} END {m=s/NR; printf "%.3f %.3f\\n",m,sqrt(ss/NR-m*m)}',
    "sum_loop": 'BEGIN {for(i=1;i<=10000;i++) s+=i; print s}',
    "mandelbrot": '''BEGIN {
        for (y=-10;y<=10;y++) {
            for (x=-32;x<=16;x++) {
                a=0; b=0
                for (i=0;i<24 && a*a+b*b<=4;i++) {
                    t=a*a-b*b+x/16; b=2*a*b+y/10; a=t
                }
                printf "%s", (i==24 ? "#" : " ")
            }
            print ""
        }
    }''',
}


def csv_rows(n):
    return b"".join(f"item{i%10},category,{i%100},{'alpha' if i%3 else 'delta'},beta,gamma\n".encode()
                    for i in range(n))


def run(cwd, command, data=b"", success=True):
    env = dict(os.environ, LC_ALL="C", NO_COLOR="1")
    env.pop("RIPGREP_CONFIG_PATH", None)
    p = subprocess.run(command, cwd=cwd, input=data, capture_output=True, timeout=30,
                       env=env)
    if success and (p.returncode != 0 or p.stderr):
        raise AssertionError((command, p.returncode, p.stderr[:1024]))
    if not success and (p.returncode <= 0 or not p.stderr):
        raise AssertionError((command, p.returncode, p.stdout[:1024], p.stderr[:1024]))
    return p.stdout


def unordered_lines(out, match_root=None):
    """Ignore traversal order while preserving duplicate records, CR and final LF."""
    lines = out.split(b"\n")
    if lines.pop():
        raise AssertionError("missing final newline")
    if match_root is None:
        lines.sort()
    else:
        # A stable sort by file keeps the order of matches within each file.
        # Skip the absolute root, which can itself contain a colon.
        start = len(os.fsencode(match_root))

        def path(line):
            end = line.find(b":", start)
            if end < 0:
                raise AssertionError(("missing match path", line[:120]))
            return line[:end]

        lines.sort(key=path)
    return lines


def record(i):
    return json.dumps({"user": {"id": i, "name": f"user{i}"}, "status": 200 if i % 3 else 404,
                       "path": "/api/objects", "ms": i % 100, "method": "GET",
                       "region": "us-east", "host": "services.us.example.com"}, separators=(",", ":"))


def terminal_check(cwd):
    # Exercise the real terminal path, including restoration and escaping.
    import pty
    import select
    import termios

    exe = ROOT / "build" / "sdu"
    folder = cwd / "browse"
    (folder / "inner").mkdir(parents=True)
    (folder / "inner" / "child.txt").write_text("x")
    (folder / "unsafe\x1b[5m").write_text("x")
    master, slave = pty.openpty()
    original = termios.tcgetattr(slave)
    proc = subprocess.Popen([exe, "--tui", "--sort", "name", folder], cwd=cwd,
                            stdin=slave, stdout=slave, stderr=subprocess.PIPE)

    def wait_for(needle):
        buf = b""
        deadline = time.monotonic() + 5
        while needle not in buf:
            assert select.select([master], [], [], max(0, deadline - time.monotonic()))[0], (needle, buf)
            buf += os.read(master, 8192)
        assert b"unsafe\x1b[5m" not in buf
        return buf

    try:
        initial = wait_for(b"q quit")
        assert b"inner/" in initial and b"unsafe\\x1b[5m" in initial, initial
        os.write(master, b"\r")
        assert b"child.txt" in wait_for(b"q quit")
        os.write(master, b"h")
        assert b"inner/" in wait_for(b"q quit")
        os.write(master, b"a")
        assert b"apparent" in wait_for(b"q quit")
        os.write(master, b"s")
        assert b"sort count" in wait_for(b"q quit")
        os.write(master, b"q")
        assert proc.wait(timeout=5) == 0, proc.stderr.read()
        assert termios.tcgetattr(slave) == original
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stderr.close()
        os.close(master)
        os.close(slave)


def checks(cwd):
    terminal_check(cwd)
    count = 0

    def compare(app, *args, data=b"", unordered=False):
        nonlocal count
        expected = run(cwd, [TOOLS[app], *args], data)
        actual = run(cwd, [ROOT / "build" / app, *args], data)
        if unordered:
            expected, actual = unordered_lines(expected), unordered_lines(actual)
        assert expected == actual, (app, args, expected, actual)
        count += 1

    for tool in TOOLS:
        exe = ROOT / "build" / tool
        assert exe.read_bytes()[:4] == b"\x7fELF"
        headers = subprocess.check_output(["readelf", "-lW", exe])
        assert b"INTERP" not in headers and b" RWE " not in headers
        assert run(cwd, [exe, "--help"])
        assert run(cwd, [exe, "--version"]).startswith(tool.encode())
        run(cwd, [exe, "--unknown-option"], success=False)

    tree = cwd / "tree"
    for directory in ["src", "nested/src", "empty", ".hidden", "skip", ".git"]:
        (tree / directory).mkdir(parents=True)
    for file in ["src/main1.rs", "nested/src/lib2.rs", "notes.md", "skip/o",
                 "a b.jpg", "PIC.JPG", ".hidden/h", "item.tmp", "keep.tmp"]:
        (tree / file).write_text("hello\n")
    (tree / ".gitignore").write_text("*.tmp\n!keep.tmp\n")
    (tree / ".ignore").write_text("skip/\n")
    (tree / ".fdignore").write_text("notes.md\n")
    (tree / "src/main1.rs").chmod(0o755)
    (tree / "empty.txt").touch()
    (tree / "loop").symlink_to(".")
    (tree / "missing").symlink_to("nowhere")
    os.link(tree / "notes.md", tree / "nested/copy.md")
    os.mkfifo(tree / "fifo")
    with (tree / "sparse").open("wb") as f:
        f.truncate(8 * 1024 * 1024)
    for options in [[], ["-u"], ["-H", "-I", "-e", "jpg"], ["-H", "-I", "-t", "l"],
                    ["-t", "f", "-t", "e"], ["-t", "d"], ["-t", "x"], ["-t", "p"],
                    ["-d", "1"], ["--exact-depth", "2"], ["-E", "src"]]:
        for j in ["1", "4"]:
            compare("sfd", "-j", j, *options, "", "tree", unordered=True)
    for pattern in [[r"[0-9]\.rs$"], ["-g", "*.rs"], ["-F", "lib2"]]:
        compare("sfd", *pattern, "tree", unordered=True)
    for pattern in [".jpg", ".JPG", "in1.", "jpg-extra", "op"]:
        compare("sfd", "-H", "-I", "-F", pattern, "tree", unordered=True)
    compare("sfd", "-H", "-I", "-F", "-t", "f", "-e", "jpg", "ic.", "tree", unordered=True)
    compare("sfd", "-a", "main1", "tree")
    compare("sfd", "--color=never", "main1", "tree")
    compare("sfd", "-c", "auto", "main1", "tree")
    sfd = ROOT / "build/sfd"
    assert run(cwd, [sfd, "-c", "always", "main[0-9]", "tree"]) == b"tree/src/\x1b[1;32mmain1\x1b[0m.rs\n"
    assert run(cwd, [sfd, "--color=always", "-pF", "src/main", "tree"]) == b"tree/\x1b[1;32msrc/main\x1b[0m1.rs\n"
    assert run(cwd, [sfd, "-calways", "-g", "main*.rs", "tree"]) == b"tree/src/\x1b[1;32mmain1.rs\x1b[0m\n"
    assert run(cwd, [sfd, "-c", "always", "main1", "tree", "-x", "printf", "%s", "{}"]) == b"tree/src/main1.rs"
    run(cwd, [sfd, "--color=bogus"], success=False)
    compare("sfd", "-p", "nested/src/lib", "tree")
    compare("sfd", "-0", "main1", "tree")
    os.utime(tree / "notes.md", (946684800, 946684800))
    for options in [["-S", "6b"], ["-S", "+1ki"], ["-S", "+1b", "-S", "-6b"],
                    ["--changed-before", "2020-01-01"], ["--changed-within", "1d"],
                    ["--type", "directory"]]:
        compare("sfd", "-u", *options, "", "tree", unordered=True)
    for flag in ["-x", "-X"]:
        compare("sfd", "-t", "file", "-e", "jpg", "", "tree", flag, "printf", "%s\\n", "{}",
                unordered=True)
    compare("sfd", "main1", "tree", "-x", "printf", "%s\\n", "{/}", "{//}", "{.}", "{/.}")
    # Exercise packing across multiple getdents buffers and an ignore-file retry.
    wide = cwd / "wide"
    wide.mkdir()
    for i in range(1200):
        (wide / f"file-{i:05}.Rs").touch()
    compare("sfd", "-e", "rs", "", "wide", unordered=True)
    (wide / ".ignore").write_text("file-00*\n")
    compare("sfd", "-e", "RS", "", "wide", unordered=True)
    repo = cwd / "index"
    repo.mkdir()
    (repo / "src").mkdir()
    for name in [".hidden", "src/a.rs", "src/another.rs", "src/other", "gone"]:
        (repo / name).write_text("data")
    run(repo, ["git", "init", "--object-format=sha1", "-q"])
    run(repo, ["git", "add", "-f", "."])
    (repo / "untracked").touch()
    (repo / "gone").unlink()
    for version in ("2", "4"):
        run(repo, ["git", "update-index", "--index-version", version])
        assert run(repo, [ROOT / "build/sfd", "--tracked", "-H"]) == run(repo, ["git", "ls-files"])
        assert run(repo, [ROOT / "build/sfd", "--tracked", "-e", "rs", "", "src"]) == (
            b"src/a.rs\nsrc/another.rs\n")
    (repo / ".git/index").write_bytes(b"DIRC" + bytes(31))
    run(repo, [ROOT / "build/sfd", "--tracked"], success=False)
    for flags in [["-sk"], ["-slk"], ["-d", "1"], ["-s", "tree/src/main1.rs"]]:
        compare("sdu", *flags, "tree", unordered=True)
    disk = int(run(cwd, ["du", "-s", "-B1", "tree"]).split()[0])
    summary = json.loads(run(cwd, [ROOT / "build/sdu", "--json", "tree"]))
    assert summary["total_bytes"] == summary["disk_bytes"] == disk
    assert summary["symlink_count"] == 2 and summary["dir_count"] == 8
    apparent = sum((tree / name).lstat().st_size for name in [
        "src/main1.rs", "nested/src/lib2.rs", "notes.md", "skip/o", "a b.jpg", "PIC.JPG",
        ".hidden/h", "item.tmp", "keep.tmp", ".gitignore", ".ignore", ".fdignore",
        "loop", "missing", "sparse"])
    assert int(run(cwd, [ROOT / "build/sdu", "-sb", "tree"]).split()[0]) == summary["apparent_bytes"] == apparent
    sdu = ROOT / "build/sdu"
    for workers in [1, 8, 32]:
        assert json.loads(run(cwd, [sdu, "--json", "-j", str(workers), "tree"])) == summary
    # A single-child chain can finish locally or acquire workers later.
    # Inodes seen before the split must still be deduplicated afterward.
    chain = cwd / "chain"
    fork = chain / "one" / "two"
    fork.mkdir(parents=True)
    (chain / "shared").write_bytes(b"123")
    (fork / "local").write_bytes(b"4567")
    assert int(run(cwd, [sdu, "-sb", "chain"]).split()[0]) == 7
    for index in range(8):
        sub = fork / str(index)
        sub.mkdir()
        (sub / "alias").hardlink_to(chain / "shared")
        (sub / "data").write_bytes(b"x" * index)
    for workers in [1, 4]:
        assert int(run(cwd, [sdu, "-sb", "-j", str(workers), "chain"]).split()[0]) == 35
    report = json.loads(run(cwd, [sdu, "--json", "--by-ext", "--top", "1", "-a", "tree"]))
    assert report["total_bytes"] == apparent
    assert report["entries"][0]["path"] == "tree/sparse" and report["truncated"]
    assert report["by_ext"][0]["bytes"] >= 8 << 20
    full = json.loads(run(cwd, [sdu, "--json", "--by-ext", "-a", "tree"]))
    assert sum(row["bytes"] for row in full["by_ext"]) == apparent
    assert run(cwd, [sdu, "-0", "-a", "--min-bytes", "1.5M", "tree"]) == b"tree/sparse\0"
    assert run(cwd, [sdu, "--tree", "-d", "1", "tree"]).splitlines()[0].endswith(b"tree/")
    snapshot = run(cwd, [sdu, "-o", "-", "tree"])
    assert json.loads(snapshot)[:2] == [1, 0]
    assert json.loads(run(cwd, [sdu, "-f", "-", "--json"], snapshot)) == summary
    run(cwd, [sdu, "--export-json", "snapshot.json", "tree"])
    assert json.loads(run(cwd, [sdu, "--import-file", "snapshot.json", "--json"])) == summary
    saved = b'[1,0,{},[{"name":"no-such-path","dsize":7},{"name":"file","dsize":3,"asize":42}]]'
    assert json.loads(run(cwd, [sdu, "-f", "-", "--json"], saved))["disk_bytes"] == 10
    for invalid in [b"{}", b'[2,0,{},[]]', b'[1,0,{},[{"name":"x"},{"name":".."}]]']:
        run(cwd, [sdu, "-f", "-"], invalid, success=False)
    assert int(run(cwd, [sdu, "-sb", "-E", "sparse", "tree"]).split()[0]) == apparent - (8 << 20)
    (tree / "skip/CACHEDIR.TAG").write_text("Signature: 8a477f597d28d172789f06886806bc55\n")
    assert int(run(cwd, [sdu, "-sb", "--exclude-caches", "tree"]).split()[0]) == apparent - 6

    records = "\n".join(record(i) for i in range(8)).encode()
    for flags, query in [("-r", ".user.name"), ("-Sr", ".user.name"), ("-c", FILTER),
                         ("-c", "."), ("-S", "."), ("-c", ".missing // 42"),
                         ("-c", ".ms |= . + 5"), ("-c", ".status == 404"),
                         ("-c", ".ms-1"), ("-c", ".ms >= 1.2"), ("-s", "length"), ("-sc", "group_by(.status) | map(length)"),
                         ("-sc", "sort_by(.ms) | .[-1]"), ("-sc", "map(.ms) | add"),
                         ("-sc", "[.[] | .user.id]"), ("-c", "keys"),
                         ("-c", "to_entries | from_entries")]:
        compare("sjq", flags, query, data=records)
    compare("sjq", "-c", ".[]", data=b'[\n {"a":1},\n {"b":2}\n]\n')
    # A late mismatch must retry the whole array without leaking a partial result.
    series = b'{"node":{"key":"abc"},"id":0},' * 10000
    for last in [b'{"node":{"key":""},"id":1}', b'{"node":{"key":"x\\ny"}}',
                 b'{"node":{"key":4},"id":2}', b'{"node":{}}', b'{}']:
        compare("sjq", "-r", ".[].node.key", data=b"[" + series + last + b"]")
    compare("sjq", "-r", ".rows[].k", data=b'{"rows":[{"k":"one"},{"k":"two"}]}\n{"rows":[]}\n{"rows":[{"k":"three"}]}')
    for last in [b']', b'{"node":{"key":"end"},"id":01}]', b'{"node":{"key":"oops}]}']:
        assert not run(cwd, [ROOT / "build/sjq", "-r", ".[].node.key"], b"[" + series + last, success=False)

    # Reuse projection storage across arrays, including a failed replay,
    # a missing field and a later record larger than the original buffer.
    chunks = [b'[{"name":"abc123456"}]', b'[]', b'[{"other":"ignored"}]',
              b'[{"name":"test00001"},{"name":"test00002"},{"name":null}]',
              b'[' + b'{"name":"value1234"},' * 750 + b'{"name":"tail"}]',
              b'[{"name":"last","id":42}]']
    compare("sjq", "-r", ".[].name", data=b"\n".join(chunks * 20))
    # Exercise overlapping word loads and the last-item fallback at each width.
    for width in (7, 8, 9, 15, 16, 17):
        values = ["A" * width, "Z" * width, "B" * width] * 40
        values += ["a" * (width - 1) + tail for tail in ('"', chr(92), chr(0), "é", " ", "x")]
        compare("sjq", "-r", ".[].name", data=json.dumps(
            [{"name": v} for v in values], separators=(",", ":"), ensure_ascii=False).encode())
    # Exact and overlapping prefix/value/suffix windows. A seemingly
    # similar key or a changed separator must not match the cached row.
    for length in range(3, 9):
        key = "a" * length
        value = "1" * (16 - length)
        row = json.dumps({key: value}, separators=(",", ":")).encode()
        changed = row.replace(b'aa"', b'ab"')
        compare("sjq", "-r", ".[]." + key,
                data=b"[" + (row + b",") * 1024 + changed + b"," + row + b"]")
        assert not run(cwd, [ROOT / "build/sjq", "-r", ".[]." + key],
                       b"[" + (row + b",") * 1024 + row + b";" + row + b"]", success=False)
    uniform = b'{"name":"123456789"},' * 20000
    # Match groups of ASCII bytes, then change a byte in a range that
    # also contains a quote or backslash. Escapes must be decoded in full.
    for text in ('A12abP03x', 'A12ab\\\\03x', 'A12ab"03x', 'A12ab\x1f03x'):
        names = ["B34cdP45a", "D56efP67b"] * 128 + [text, "end"]
        compare("sjq", "-r", ".[].name", data=json.dumps(
            [{"name": name} for name in names], separators=(",", ":")).encode())
    for last in [b']', b'{"name":"broken}]', b'{"name":"bad' + bytes([1]) + b'char"}]']:
        assert not run(cwd, [ROOT / "build/sjq", "-r", ".[].name"], b"[" + uniform + last, success=False)

    # An optional integer after the string can change width. Require the
    # closing braces, mandatory commas and valid numbers on every record.
    nested = b'{"node":{"name":"abcdefghi","k":0}},' * 1024
    for last in [b'{"node":{"name":"123456789","k":251}}',
                 b'{"node":{"name":"different","k":-1}}',
                 b'{"node":{"name":"last","k":20}}']:
        compare("sjq", "-r", ".[].node.name", data=b"[" + nested + last + b"," + nested + last + b"]")
    for bad in [b"01", b"", b"23.0.0", b"4x"]:
        wrong = b'{"node":{"name":"abcdefghi","k":' + bad + b'}},'
        data = b"[" + nested + wrong + nested[:-1] + b"]"
        assert not run(cwd, [ROOT / "build/sjq", "-r", ".[].node.name"], data, success=False)

    # Vary the phase across refills and retain the last record for END.
    rows = (b"prefix,3\nprefix,3\nprefix,7\n" * 31001) + b"tail,23"
    for program in ["{s+=$2} END {print s,NR,FNR,$1,$2}", "{print $1} END {print NR,$0}"]:
        compare("sawk", "-F", ",", program, data=rows)
    compare("sawk", "-F", ",", "{s+=$2} END {print s}", data=b"a,0.5\nb,-1.5\n" * 2000)
    compare("sawk", "{print $1}", data=b"up\ndown\n" * 2000 + b"late\n" + b"up\ndown\n" * 2000)

    compare("sjq", "-r", ".a", data=b'{"a":"x\\ny"} {"a":"\\u2764"}')
    compare("sjq", "-n", "{a: 42}")
    compare("sjq", "--raw-output0", ".user.name", data=records)
    compare("sjq", "--raw-input", "--compact-output", ".", data=b"first\n\nlast")
    compare("sjq", "-Rs", ".", data=b'hello\n"quoted"\n')
    compare("sjq", "-n", "--arg", "str", 'x" | empty, .', "--argjson", "obj",
            '{"nested":[1,2]}', '{$str, $obj, value:$obj.nested[1]}')
    compare("sjq", "-nc", "--args", "$ARGS", 'abc', 'a b', '34')
    compare("sjq", "-nc", "--jsonargs", "$ARGS.positional", 'true', '[0]', '{"a":1}')
    compare("sjq", "-nc", "[$ENV.LC_ALL,env.LC_ALL,$ARGS.positional]")
    compare("sjq", "-nr", '"locale=\\($ENV.LC_ALL)"')
    (cwd / "env.jq").write_text("env.LC_ALL")
    compare("sjq", "-nr", "-f", "env.jq")
    (cwd / "values").write_bytes(b'{"id":1}\n{"id":2}\n')
    (cwd / "pick.jq").write_text("# filter\n{key:.id, items:$items, raw:$data}")
    compare("sjq", "--slurpfile", "items", "values", "--rawfile", "data", "values",
            "--unbuffered", "-f", "pick.jq", "values")
    run(cwd, [ROOT / "build/sjq", "--raw-output0", "."], b'"nul\\u0000"', success=False)
    run(cwd, [ROOT / "build/sjq", "-n", "--argjson", "bad", "[", "$bad"], success=False)
    compare("sjq", "-c", "from_entries", data=b'[{"key":"a","value":2},{"key":"a","value":5}]')
    for query in ['.[] as $x | .[0] + $x', '.[0] as $x | .[2] as $x | {$x}',
                  'reduce .[] as $x (0; . + $x)', 'foreach .[] as $x (0; . + $x; [$x,.])',
                  'def double: . * 2; map(double)', 'def scale($x): . * $x; map(scale(5))',
                  'def shift($x;$y): . + $x - $y; map(shift(3;1))',
                  '.[0] as $x | def get: $x; .[2] as $x | [get,$x]',
                  'map(if . >= 4 then . / 2 else . end)', '.[1] /= 2']:
        compare("sjq", "-c", query, data=b"[1,2,4,6]")
    compare("sjq", "-c", 'walk(if type == "number" then . + 1 else . end)',
            data=b'{"a":[2,"ok",{"b":4}],"c":false}')
    for query in ["transpose", "combinations"]:
        for src in [b'[]', b'[[1,2],[3]]', b'[[1,"a"],[],[4]]', b'[["a","b"],[1,2,3]]']:
            compare("sjq", "-c", query, data=src)
    for query in ['test("abc";"i")', r'test("\\D";"i")', 'capture("(?<Word>[A-Z]+)";"i")',
                  'scan(".")', 'test("no match")', 'capture("(?<key>[A-Z]+)=(?<id>[0-9]+)")',
                  'match("[0-9]+";"g")', 'match("(?<key>[A-Z]+)=(?<id>[0-9]+)")',
                  'scan("([A-Z]+)=([0-9]+)")', 'scan("[0-9]+")', 'sub("[0-9]+";"N")',
                  'gsub("[0-9]+";"n")', 'gsub("^";"prefix")', 'scan("")']:
        compare("sjq", "-c", query, data='"é ABC=42 DEF=123"\n"xyz"'.encode())
    compare("sjq", "-rc", 'select(.user.name | test("user[0-4]$")) | .user.id', data=records)
    for query in ['test("[")', 'test("q";"z")', 'gsub("x")', 'def x: 1; $missing']:
        run(cwd, [ROOT / "build/sjq", "-c", query], b'"x"', success=False)

    groups = b'{"x":1}\n{"x":1.0}\n{"x":"1"}\n{}\n{"x":true}\n{"x":0}\n{"x":1}'
    for flags in ["-s", "-sc", "-sj"]:
        compare("sjq", flags, "group_by(.x) | map(length)", data=groups)
    compare("sjq", "-c", ".x |= . + 7", data=b'{"x":1}\n{"x":24}\n{"x":-3}\n{"x":2,"x":5}')
    for query in [".a.b[0] |= . + 1", ".a.b[-1] *= 4", ".a.b[1] -= 2", ".missing.x //= 5",
                  ".arr[2].x = 3", "del(.a.b[0])", "del(.a.b)", "del(.gone)", ".a == .c",
                  ".a.b > [2,0]", ".a.b += null", ".a.b[0] += 2 | .a.b[1] = .a.b[0]"]:
        compare("sjq", "-c", query, data=b'{"a":{"b":[2,3],"d":1},"c":{"d":1.0,"b":[2,3]}}')
    for style in ["@csv", "@tsv", "@json", "@text", "tostring"]:
        compare("sjq", "-r", style, data=json.dumps(['a,"b', "c\td\ne\\f", None, 4, False]).encode())
    for style in ["@uri", "@html", "@base64", "@base64 | @base64d"]:
        compare("sjq", "-r", style, data=json.dumps("a & <b>'é\n").encode())
    compare("sjq", "-c", ".", data=b'{"s":"abc"}\n{"s":"\\u007f"}\n{"s":"abc"}')
    # A compact array may learn a different object shape from its neighbours.
    # Vary scalar widths, nested keys and separators, then force the full parser.
    arrays = (b'{"x":0}\n{"x":1}\n[]\n[{},{"n":{"a":0}},{"n":{"a":"],}"}},{"b":1}]\n'
              b'[{"z":1,"a":2},{"z":2,"z":3}]\n[{"x":1},{"\\u0078":2,"x":3}]\n'
              b'[{"x":1},{"x":"\\u007f"}]\n[{"x":1},null,[-2.5,true]]\n{"x":2}')
    for flags in ("-c", "-cj", "-cS"):
        compare("sjq", flags, ".", data=arrays)
    # Cross the reader and writer block size. An invalid final element must
    # never leave a partially copied array on stdout.
    prefix = b'[' + b'{"id":1234,"name":"item"},' * 11000
    compare("sjq", "-c", ".", data=prefix + b'{"id":0,"name":""}]')
    for suffix in (b']', b'{"id":01,"name":"item"}]', b'{"id":0,"name":"x\x01y"}]',
                   b'{"id":0,"name":"item"}{}]', b'{}]junk', b'{}'):
        assert not run(cwd, [ROOT / "build/sjq", "-c", "."], prefix + suffix, success=False)
    compare("sjq", "-r", ".a", data=b'{"a":"abc"}\n{"b":1}\n{"a":2}\n{"a":{}}\n{"a":3}')
    for suffix in [b'{"a":"abc}', b'{"a":01}', b'{"a":1}junk', b'{"a":"x\x01y"}']:
        for flags, query in [("-r", ".a"), ("-s", "length")]:
            run(cwd, [ROOT / "build/sjq", flags, query], b'{"a":"abc"}\n' + suffix, success=False)

    # After two similar records the scanner may compare common strings
    # along with keys. A late change must invalidate the entire comparison.
    varied = records + b"\n" + records.replace(b"services.us.example.com", b"services.us.example.org")
    for flags, query in [("-r", ".user.name"), ("-s", "length"), ("-c", "."),
                         ("-c", FILTER), ("-c", ".ms |= . + 1")]:
        compare("sjq", flags, query, data=varied)
    invalid = varied + b"\n" + records.replace(b"example.com", b"example.\x01om", 1)
    run(cwd, [ROOT / "build/sjq", "-s", "length"], invalid, success=False)

    # Exercise both the compact scalar path and full parser fallback. The
    # same keys at the wrong depth must never satisfy a path expression.
    rng = random.Random(7)
    mixed = []
    for i in range(256):
        name = rng.choice([i, "", "é", "plain", 'x"y', "\\", None, False, {"n": i}, [i]])
        row = {"name": "wrong", "other": {"user": {"name": "wrong"}}, "user": {"name": name}}
        if i % 9 == 0:
            del row["user"]["name"]
        mixed.append(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
    for flag in ["-r", "-c", "-j"]:
        compare("sjq", flag, ".user.name", data="\n".join(mixed).encode())
    # sfd: ancestor .gitignore, .git/info/exclude, ** globs, [a-z] classes, escaped \! / \#, and LS_COLORS.
    gitrepo = cwd / "gitrepo"
    (gitrepo / ".git/info").mkdir(parents=True)
    (gitrepo / "sub/deep").mkdir(parents=True)
    (gitrepo / ".gitignore").write_text("*.bak\n!keep.bak\n**/gen/\n\\!bang.txt\n\\#hash.txt\nfile[0-9].log\n")
    (gitrepo / ".git/info/exclude").write_text("secret.key\n")
    for rel in ["sub/a.bak", "sub/keep.bak", "sub/gen/x.txt", "sub/deep/ok.rs",
                "sub/!bang.txt", "sub/#hash.txt", "sub/file3.log", "sub/filex.log", "sub/secret.key"]:
        (gitrepo / rel).parent.mkdir(parents=True, exist_ok=True)
        (gitrepo / rel).write_text("x\n")
    got = sorted(run(cwd, [sfd, "", "gitrepo/sub"]).decode().splitlines())
    assert got == [
        "gitrepo/sub/deep/", "gitrepo/sub/deep/ok.rs", "gitrepo/sub/filex.log", "gitrepo/sub/keep.bak"
    ], got
    env_ls = dict(os.environ, LS_COLORS="di=01;34:ex=01;32:*.rs=36")
    colored = subprocess.check_output([sfd, "-c", "always", "", "tree"], cwd=cwd, env=env_ls)
    assert b"\x1b[01;34mtree/src\x1b[0m/" in colored
    assert b"\x1b[01;32mtree/src/main1.rs\x1b[0m" in colored
    assert b"\x1b[36mtree/nested/src/lib2.rs\x1b[0m" in colored
    # sdu: hard-link (dev, ino) deduplication metadata in detailed reports & duplicate root args.
    assert summary["hardlink_dedup_count"] == 1
    assert summary["hardlink_dedup_bytes"] > 0
    tree_rep = json.loads(run(cwd, [sdu, "--json", "--tree", "-a", "tree"]))
    assert tree_rep["hardlink_dedup_count"] == 1
    assert any(row["kind"] == "hardlink" and row["bytes"] == 0 for row in tree_rep["entries"])
    cur_apparent = int(run(cwd, [sdu, "-sb", "tree"]).split()[0])
    dup_root = run(cwd, [sdu, "-sb", "tree", "tree"]).decode().splitlines()
    assert len(dup_root) == 1 and int(dup_root[0].split()[0]) == cur_apparent, dup_root
    assert int(run(cwd, [sdu, "-slb", "tree"]).split()[0]) == cur_apparent + (tree / "notes.md").lstat().st_size

    # sjq: float math, %, unary -, container ops, std.math builtins, and/or/not, elif, interpolation, sub/gsub capture filters.
    for query in [
        "10 / 4", "4 / 2", "1.5 + 2.5", "7 % 3", "-.a", "-(1 + 2)",
        "[1, 2] + [3, 4]", "[1, 2, 3, 2] - [2]", '{"a":1,"b":2} + {"b":3,"c":4}',
        '{"a":{"x":1,"y":2}} * {"a":{"y":9,"z":3}}', '"ab" * 3', '"a,b,c" / ","',
        "[1.5, 2.5, 3] | add", '["a","b","c"] | add', "[[1],[2,3]] | add",
        "floor", "ceil", "round", "sqrt", "pow(2; 10)", "abs",
        "(true and false), (false or true), (true | not)",
        'if .a > 10 then "big" elif .a > 3 then "mid" else "small" end',
        r'"a=\(.a) name=\(.name | ascii_upcase)"',
        '"a=1 b=22" | sub("(?<k>[a-z]+)=(?<v>[0-9]+)"; "\\(.v):\\(.k)")',
        '"a=1 b=22" | gsub("(?<k>[a-z]+)=(?<v>[0-9]+)"; "\\(.v):\\(.k)")',
        '[3,1,2] | [min, max, reverse]', '[[1,[2,3]],4] | flatten',
        '("hello" | startswith("he")), ("hello" | endswith("lo")), ("a,b" | split(",") | join("-"))',
    ]:
        inp = b'{"a":5,"name":"sweat"}' if any(x in query for x in [".a", ".name"]) else b"4.75"
        if query == "sqrt":
            inp = b"9"
        elif query == "abs":
            inp = b"-12.5"
        compare("sjq", "-c", "--", query, data=inp)

    # sawk: output redirection (> / >> / close), full POSIX sprintf/printf, and sub/gsub anchor & escape parity.
    out1 = cwd / "sawk_out1.txt"
    out2 = cwd / "sawk_out2.txt"
    redir_prog = (
        f'BEGIN {{ print "h1" > "{out1}"; print "h2" >> "{out1}"; '
        f'printf "%-6s %04d\\n", "ok", 7 > "{out2}"; '
        f'print (3 > 2) >> "{out2}"; close("{out1}"); print "reset" > "{out1}" }}'
    )
    run(cwd, [ROOT / "build/sawk", redir_prog])
    assert out1.read_text() == "reset\n"
    assert out2.read_text() == "ok     0007\n1\n"
    for program, payload in [
        ('BEGIN { print sprintf("%-8s|%05d|%+d|%#x|%X|%o|%8.2f|%.2e|%g|%c|%%", "hi", 42, 7, 255, 255, 64, 3.14159, 1234.5, 0.000012, 65) }', b""),
        ('BEGIN { print sprintf("%*.*f", 8, 3, 1.5) }', b""),
        ('{ n = gsub(/^a/, "X"); print n, $0 }', b"aaa\nbab\n"),
        (r'{ gsub(/foo/, "[&]\\&\\\\&"); print }', b"foo bar foo\n"),
        ('{ n = sub(/x/, "Y", $2); print n, $1, $2 }', b"a xbx\nc ddd\n"),
    ]:
        compare("sawk", program, data=payload)

    for bad in [b'{"a":"x",}', b'{"a":0,"b":01}', b'{"a":1}garbage', b'{"a":1,"b":{"c":}}']:
        run(cwd, [ROOT / "build/sjq", "-r", ".a"], bad, success=False)

    for program in AWK_CASES.values():
        compare("sawk", "-F,", program, data=csv_rows(250))
    data = b"alpha 7 4\nbeta 2 1\nalpha 3 6"
    for program in [SUM, "{print $1}", "{print NR, NF, $NF}", "/alpha/", '$1 == "beta"',
                    '$1 ~ /^a/ {print $2}', 'BEGIN {OFS=","} {print $1,$3}', "END {print NR}",
                    "{if ($2 < 3) next; print $1}", "{print toupper($1), length($1)}",
                    "{print substr($1,2,3), index($1,\"a\")}", '{gsub(/a/,"X");print}',
                    '{printf "%s %.2f\\n",$1,$2/3}', '{$2 += 2;print}', '$2 > 3 {print $1,$2}']:
        compare("sawk", program, data=data)
    compare("sawk", "{c[$1]++} END {for (k in c) print k, c[k]}", data=data, unordered=True)
    compare("sawk", "-F,", SUM, data=b"x,a,3.5\ny,b,2.25\n")
    compare("sawk", "-F,", SUM, data=b"x,a,\ny,b,-5.75\nz,c,10")
    compare("sawk", "BEGIN {s=1} {s += $2} END {print s,NR,NF,$1}", data=data)
    compare("sawk", "-F,", "{total += $2} END {print total}",
            data=b"".join(f"row,{rng.randrange(-1000, 1000)},100\n".encode() for _ in range(4096)))
    compare("sawk", "-v", "min=4", "$2 >= min", data=data)
    for program in [
            'NR==1, NR==2 {print NR,$1}',
            '/beta/,/alpha/ {print $0}',
            '{for (i=1;i<=NF;i++) {if(i==2) continue; print i,$i}}',
            '{i=0; while(i<NF){if(++i>2) break; print $i}}',
            '{i=NF; do {print $i} while(--i>0)}',
            '{if($2>3) print "large"; else print ($2==2 ? "two" : "three")}',
            '{a[$1]++; if ($1 in a) print a[$1]; delete a[$1]}',
            '{print $2++, $2, 2^3^2}',
            '{NF=2; print; NF=3; $3="end"; print}',
            '{print split($0,a,/ +/),a[2],length(a)}',
            '{print match($1,/ph/),RSTART,RLENGTH}',
            '{print sprintf("%s %.2f",$1,sqrt($3))}',
            'NR==2 {exit} END {print NR, $1}',
            'BEGIN {print sin(0),cos(0),exp(0),log(1),atan2(0,1)}']:
        compare("sawk", program, data=data)
    compare("sawk", "-v", "RS=:", "{print NR, NF, $1}", data=b"aa bb:cc::d")
    compare("sawk", "-v", "RS=[;:]+", "{print NR, NF, $1}", data=b"aa bb::cc:;d;;;")
    compare("sawk", 'BEGIN {RS="[,;]+"} {print NR, $0}', data=b"ab;;cd,ef,g")
    compare("sawk", 'BEGIN {RS=""} {print NR, NF, $0}', data=b"\n\na b\nc\n\nxx y\n\n\nz\n")
    compare("sawk", 'NR==1 {RS=":"} {print NR,$0}', data=b"head\na:b:c")
    compare("sawk", 'BEGIN {getline first; print first,NR,NF} {print NR,NF,$1}', data=data)
    compare("sawk", 'BEGIN {while ((getline x) > 0) print NR,x; print getline x}', data=data)
    compare("sawk", '{if (getline x) print NR,$1,x; else print "last",$0}', data=data)
    compare("sawk", '{print (getline),NR,$0,NF}', data=data)
    compare("sawk", '{getline a[NR]; print NR,$0,a[NR]}', data=data)
    compare("sawk", 'BEGIN {RS="[,:]+"; while ((getline x)>0) print NR,x}', data=b"abc::,,de:f")
    compare("sawk", "-F[,;]+", "{print $2,NF}", data=b"a,,;b;c\nx,y;z;")
    compare("sawk", "{print $1,$2}", data=b"abc\r\n\n  one\ttwo\r\n")
    compare("sawk", "{print $2,$1,$1,$0,$2,$3,$8}", data=data)
    compare("sawk", '-F,', 'BEGIN {OFS="--";ORS="!"} {print $1,$2,$3}', data=b"a,,b\nx,y,z")
    uneven = b",a,,\n\nx,y,z\none\none,two\n1,2,3\n4,5,6,7,8\n9,10,11"
    for query in [SUM, "{print $1}", "{print $1,$3,$5}", "{print $3,$4}"]:
        compare("sawk", "-F,", query, data=uneven)
    # A two-column projection can copy short spans together. Interleave
    # empty, short, noncanonical numeric and long fields across buffer edges.
    rng = random.Random(27647)
    values = [b"", b"0", b"4", b"003", b"-2", b"1.2", b"3e1", b"same", b"sXXe",
              b"same-suffix", b"12345678", b"123456789", b"longer than eight"]
    records = [b",".join(rng.choices(values, k=rng.randrange(0, 8))) for _ in range(18000)]
    records.extend([b"q" * 262145 + b",a,7,same", b",,1,same", b"x,y,z", b"last"])
    sample = b"\n".join(records)
    for query in ['{print $1,$3}', '{print $2,$5}', '{print $1,$2}',
                  r'{printf "%s:%d\n",$1,$3}', '$4 == "same" {print $1,$3}',
                  '$4 == "" {print $1,$3}', '$4 != "same" {print $1,$3}',
                  '$5 == "longer than eight" {print $2,$4}', '$4 == "0" {print $2,$3}',
                  '$6 == "12345678" {print $3,$4}', '$5 == "sXXe" {print $1,$2}']:
        compare("sawk", "-F,", query + ' END {print NR,FNR,NF,$0}', data=sample)
    compare("sawk", "-F,", 'BEGIN {RS=":";OFS="|";ORS="!"} $4=="same" {print $1,$3}',
            data=b"a,b,c,same::x,y,z,sXXe:aa,,cc,same")
    for query in ['$3 >= 10 {total += $3} END {print total, NR, $0}',
                  '$3 < 5 {print $0}', '$3 > 999 {total += $3} END {print "[" total "]"}']:
        compare("sawk", "-F,", query, data=b"x,00,4\nx,y,12\na,b,97\nz,z,2")
    for query in ['{a[$2]++} END {for(k in a) print k,a[k]}',
                  '/^a|3/ {n++} END {print n, NR, NF, $0}',
                  '/two/ {n++} END {print n}', '/[0-9]+/ {a[$1]++} END {print a[1]}',
                  '{n+=NF} END {print n}', '/nothing/ {n++} END {print n,NR}']:
        compare("sawk", "-F,", query, data=uneven, unordered=True)
    mixed = b"longprefixA,003\nlongprefixB,-2\nlongprefixA,5.5\nlongprefixB,n/a\n,1\n"
    for program in ['{total[$1]+=$2} END {for(k in total) print k,total[k]}',
                    '{for(i=1;i<=NF;i++) a[$i]++} END {for(k in a) print k,a[k]}']:
        compare("sawk", "-F,", program, data=mixed * 5000, unordered=True)
    for program in [r'{printf "%s = %d!\n",$1,$2}',
                    '$2 >= 3 {s += $2*$2} END {print s,NR,NF,$1}',
                    '$2 < 3 {print $0}', '$1 != "longprefixA" {print $2,$1}',
                    '{gsub(/long/,"L"); print} END {print $0,NF}',
                    '{a+=$2; b+=a*$2} END {print a,b}',
                    '{s+=$2*$2} END {print s,NR,$2}']:
        compare("sawk", "-F,", program, data=mixed + b"longlongprefixA,0")
    for program in ['BEGIN{for(i=0;i<0;i++) s+=1; print "[" s "]",i}',
                    'BEGIN{for(i=2;i>0 && 4/i>=1;i--){x+=i; y=x} print x,y,i}',
                    'BEGIN{for(i=1;i<=3;i++) a=b; print "[" a "]"}',
                    'BEGIN{ORS="!"; for(i=0;i<2;i++){for(j=0;j<3;j++) print (j==i?"Y":"N")}}']:
        compare("sawk", program)
    long_string = b"x" * (1 << 19)
    compare("sawk", "{print $1}", data=b"first\n" + long_string + b" y\nlast")
    compare("sjq", "-r", ".a", data=b'{"a":""}\n{"a":"' + long_string + b'"}\n{"a":"end"}')
    (cwd / "script").write_text("{print FNR,NR,$1}")
    (cwd / "input").write_bytes(data)
    compare("sawk", "-f", "script", "input", "input")
    compare("sawk", 'BEGIN {while ((getline line < "input")>0) print NR,line; close("input"); '
            'getline < "input"; print $0,NF,NR; print (getline x < "missing")}')
    compare("sawk", '{getline x;print NR,FNR,FILENAME,$1,x}', "input", "input")
    compare("sawk", 'BEGIN {getline x} {print NR,FNR,$0;nextfile}', "input", "input")
    compare("sawk", "{print NR, FNR; nextfile}", "input", "input")
    compare("sawk", 'function fact(n) {if (n<2) return 1; return n*fact(n-1)} {print fact($2)}', data=data)
    compare("sawk", 'function inc(a,k) {return ++a[k]} function nextid(b,k) {return inc(b,k)} '
            '{print nextid(seen,$1), seen[$1]}', data=data)
    compare("sawk", 'function last(line, a,n){n=split(line,a);return a[n]} {print last($0),n}', data=data)
    compare("sawk", 'BEGIN {print ARGC,ARGV[1]; delete ARGV[2]} {print FNR,NR}', "input", "input")
    compare("sawk", '{print tag,$1}', "tag=one", "input", "tag=two", "input")
    (cwd / "startup").write_text('BEGIN {print "start", msg}')
    compare("sawk", "-f", "startup", "-f", "script", "-v", "msg=hello", "input")
    for app, args, data in [("sfd", ["["], b""), ("sfd", ["", "missing"], b""),
                            ("sdu", ["missing"], b""), ("sjq", ["."], b'{"bad"'),
                            ("sjq", ["select("], b""), ("sawk", ["{print"], data),
                            ("sawk", ["{print 1/0}"], data)]:
        run(cwd, [ROOT / "build" / app, *args], data, success=False)
    print(f"CLI tools passed {count} differential cases plus ELF, summary and error checks")


def scaling_cases(cwd, only):
    """Exercise large groups and ordered single-file output separately from the tree suite."""
    if not only or "sawk" in only:
        with (cwd / "groups.csv").open("w") as stream:
            for i in range(100000):
                print(f"warehouse-{i % 10000},category,{i % 200},alpha,beta,gamma", file=stream)
        for finish in ['print sum["warehouse-1"],sum["warehouse-2504"]',
                       'k="warehouse-1";print sum[k],sum["warehouse-2504"]',
                       'for(k in sum) t+=sum[k];print t']:
            yield "sawk", ["-F,", "{sum[$1]+=$3} END {" + finish + "}", "groups.csv"]
    if not only or "sgrep" in only:
        rng = random.Random(56217)
        labels = ["ERROR", "WARN", "FATAL"] + ["DEBUG"] * 15
        with (cwd / "events.log").open("wb") as stream:
            for _ in range(2000):
                for j in range(rng.randrange(60, 230)):
                    line = f"{j:10d} {rng.choice(labels)} {'x' * rng.randrange(8, 170)}\n"
                    stream.write(line.encode())
        for pattern in ["ERROR", "ERROR|WARN|FATAL"]:
            yield "sgrep", [pattern, "events.log"]


def benchmark(cwd, blood, large, grep_tree, grep_archives, awk_suite, only, runs, output):
    du_metadata = {}
    if not only or "sfd" in only or "sdu" in only:
        tree = cwd / "bench"
        directories = 5841 if large else 256
        for i in range(directories):
            directory = tree / str(i)
            directory.mkdir(parents=True)
            for j in range(64):
                if j == 63:
                    (directory / "link").symlink_to("file0.jpg")
                else:
                    suffix = "jpg" if j % 4 == 0 else "rs"
                    (directory / f"file{j}.{suffix}").write_bytes(b"x")
        if not only or "sdu" in only:
            du_metadata = {
                "file_count": directories * 63,
                "symlink_count": directories,
                "dir_count": directories + 1,
                "apparent_bytes": int(run(cwd, ["du", "-sb", "bench"]).split()[0]),
            }
    if not only or "sjq" in only:
        with (cwd / "access.ndjson").open("w") as access:
            for i in range(150000 if large else 20000):
                print(record(i), file=access)
        (cwd / "entries.json").write_text(json.dumps([{"key":f"k{i}", "value":i} for i in range(5000)]))
    if not only or "sawk" in only:
        with (cwd / "data.csv").open("wb") as csv:
            rows = csv_rows(10000)
            for _ in range(800 if large else 10):
                csv.write(rows)
    cases = [("sfd", ["-j", "8", "", "bench"]), ("sdu", ["--json", "bench"])]
    cases.extend(("sfd", ["-j", "1", *args, "", "bench"])
                 for args in [[], ["-u"], ["-e", "jpg"], ["-t", "l"]])
    cases.extend(("sjq", [flag, query, "access.ndjson"]) for flag, query in [
        ("-r", ".user.name"), ("-Sr", ".user.name"), ("-c", FILTER), ("-c", "."), ("-s", "length"),
        ("-sc", "group_by(.status) | map(length)"), ("-c", ".ms |= . + 1")])
    cases.append(("sjq", ["-c", "from_entries", "entries.json"]))
    # The six text cases use the main CSV. Keep the additional
    # interpreter workloads on a smaller fixture to bound the suite time.
    queries = list(AWK_CASES.values())
    cases.extend(("sawk", ["-F,", query, "data.csv"]) for query in queries[:6])
    cases.append(("sawk", ["-F,", "{n+=NF} END {print n}", "data.csv"]))
    if awk_suite and (not only or "sawk" in only):
        (cwd / "extra.csv").write_bytes(rows * (10 if large else 1))
        cases.extend(("sawk", ["-F,", query, "extra.csv"]) for query in queries[6:])
    if grep_tree:
        cases.extend(("sgrep", [*args, str(grep_tree.resolve())]) for args in [
            ["fn "], ["-l", "fn"], ["-c", "fn"], ["fn |struct |enum "], ["--files"]])
    if grep_archives:
        cases.append(("sgrep", ["-z", "fn ", str(grep_archives.resolve())]))
    time_cases(cwd, blood, cases, only, ordered=False, du_metadata=du_metadata,
               runs=runs, output=output)


def time_cases(cwd, blood, cases, only, ordered, du_metadata=None, runs=5, output=None):
    groups = []
    scores = {}
    for tool, args in cases:
        if only and tool not in only:
            continue
        oracle = "rg" if tool == "sgrep" else TOOLS[tool]
        commands = [[ROOT / "build" / tool, *args], [oracle, *args]]
        if tool == "sdu":
            commands[1] = ["du", "-s", "-B1", args[-1]]
        if blood:
            commands.append([blood / ("b" + tool[1:]), *args])

        def normalize(cmd, out):
            if tool == "sfd":
                return unordered_lines(out)
            if tool == "sgrep" and not ordered:
                if args[0] in ("--files", "-l", "-c"):
                    return unordered_lines(out)
                return unordered_lines(out, args[-1])
            if tool == "sdu":
                if cmd[0] == "du":
                    return int(out.split()[0])
                summary = json.loads(out)
                total = summary["total_bytes"]
                if type(total) is not int or total < 0 or summary["root"] != args[-1]:
                    raise AssertionError((cmd, "invalid disk summary"))
                expected = dict(du_metadata or {}, disk_bytes=total)
                if "error_count" in summary:
                    expected["error_count"] = 0
                for key, value in expected.items():
                    if type(summary[key]) is not int or summary[key] != value:
                        raise AssertionError((cmd, key, value, summary[key]))
                return total
            return out

        ref = normalize(commands[1], run(cwd, commands[1]))
        samples = {Path(c[0]).name: [] for c in commands}
        for i in range(2 + runs):
            offset = i % len(commands)
            for cmd in commands[offset:] + commands[:offset]:
                start = time.perf_counter()
                out = run(cwd, cmd)
                elapsed = time.perf_counter() - start
                if normalize(cmd, out) != ref:
                    raise AssertionError((cmd, "output differs from", oracle, "round", i + 1))
                # Release the pipe buffer outside the next command's timed interval.
                del out
                if i >= 2:
                    samples[Path(cmd[0]).name].append(1000 * elapsed)
        label = " ".join(args)
        if tool == "sawk":
            for name, program in AWK_CASES.items():
                if args[1] == program:
                    label = f"{name} ({args[2]})"
                    break
        if output:
            # Never export absolute paths or captured file contents.
            category = label
            if tool == "sgrep":
                category = " ".join(args[:-1]).strip()
            elif tool == "sawk" and args[-1] == "groups.csv":
                program = args[1]
                category = ("all groups" if "for(" in program else
                            "variable key" if "sum[k]" in program else "literal keys")
            for series, values in zip(("Sweat", "Reference", "Blood"), samples.values()):
                groups.append({"category": f"{tool} · {category}", "series": series,
                               "values": [round(ms * 1_000_000) for ms in values]})
        times = {k: median(v) for k, v in samples.items()}
        print(label, " | ".join(f"{k} {v:.2f} ms" for k, v in times.items()), flush=True)
        if blood:
            ratio = times[tool] / times["b" + tool[1:]]
            scores.setdefault(tool, []).append(ratio)

    if output:
        if not groups:
            raise ValueError("no workloads selected for export")
        report = {
            "title": "CLI latency",
            "subtitle": f"{runs} timed runs after two warmups. Reference uses fd, du, jq, awk or rg. Lower is faster.",
            "divisor": 1_000_000, "unit": "ms", "groups": groups,
        }
        output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if scores:
        print("Sweat vs Blood (5% margin around Blood's median)")
        for name, ratios in [*scores.items(), ("Total", sum(scores.values(), []))]:
            faster = sum(r < 0.95 for r in ratios)
            slower = sum(r > 1.05 for r in ratios)
            close = len(ratios) - faster - slower
            print(f"{name}  {faster} faster  {close} within 5%  {slower} slower")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("CLI correctness checks require Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--benchmark", action="store_true")
    mode.add_argument("--scaling", action="store_true", help="time 10,000-key grouping and ordered single-file search")
    parser.add_argument("--large", action="store_true", help="use 373,824 files, 150k NDJSON records and 8M CSV rows")
    parser.add_argument("--blood-dir", type=Path, help="directory containing bfd, bdu, bjq, bawk and bgrep")
    parser.add_argument("--awk-suite", action="store_true", help="add the remaining 12 AWK categories")
    parser.add_argument("--grep-tree", type=Path, help="also compare sgrep, rg and optional bgrep on a Rust tree")
    parser.add_argument("--grep-archives", type=Path, help="compare -z on a directory of .gz and .zst files")
    parser.add_argument("--only", choices=[*TOOLS, "sgrep"], action="append", help="limit timings to an app (repeatable)")
    parser.add_argument("--runs", type=int, help="measured runs per case after two warmups (default 5)")
    parser.add_argument("--output", type=Path, help="write verified samples as Sweat Charts JSON")
    opts = parser.parse_args()
    if (opts.output or opts.runs is not None) and not (opts.benchmark or opts.scaling):
        parser.error("--runs and --output require --benchmark or --scaling")
    if opts.runs is None:
        opts.runs = 5
    if opts.runs < 1:
        parser.error("--runs must be positive")
    if opts.scaling and (opts.large or opts.awk_suite or opts.grep_tree or opts.grep_archives
                         or set(opts.only or ()) - {"sawk", "sgrep"}):
        parser.error("--scaling uses its own fixtures and supports --only sawk or --only sgrep")
    if opts.benchmark and opts.only and "sgrep" in opts.only and not (opts.grep_tree or opts.grep_archives):
        parser.error("sgrep benchmarks require --grep-tree or --grep-archives")
    dependencies = [*TOOLS.values(), "readelf", "git"]
    if (opts.scaling or opts.benchmark and (opts.grep_tree or opts.grep_archives)) and (
            not opts.only or "sgrep" in opts.only):
        dependencies.append("rg")
    for name in dependencies:
        if not shutil.which(name):
            raise SystemExit(f"missing test dependency {name}")
    with tempfile.TemporaryDirectory() as temp:
        checks(Path(temp))
        if opts.benchmark:
            benchmark(Path(temp), opts.blood_dir.resolve() if opts.blood_dir else None, opts.large,
                      opts.grep_tree, opts.grep_archives, opts.awk_suite, opts.only, opts.runs, opts.output)
        elif opts.scaling:
            time_cases(Path(temp), opts.blood_dir.resolve() if opts.blood_dir else None,
                       scaling_cases(Path(temp), opts.only), opts.only, ordered=True, runs=opts.runs, output=opts.output)
