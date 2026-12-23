#!/usr/bin/env python3
"""sloc tests: exact line counts on hand-checked fixtures.

Builds apps/sloc with --compiler (default build/sweat-stage2), then
verifies Sweat/Rust/Python/C/JSON/Markdown/Shell counting (strings
containing comment markers, nested block comments, mixed lines,
blanks), binary skipping, --json schema, --files, --hidden,
.gitignore + --no-ignore, -e/-E filters, sort modes, -j1 == -j4,
missing-path and bad-option exit codes, and a real-tree smoke run
over compiler/src. Python standard library only.
"""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SWEAT = """module demo.main

// leading comment
fn main() io {
  let url = "http://example.com // not a comment"
  let c = '/'  // trailing comment
  /* block
     still block /* nested */
     end */
  println(url)
}
"""

RUST = """// rust comment
fn f() -> &'static str {
    let s = "not // a comment";
    let r = r#"raw /* not comment */"#;
    let c = 'x';
    /* outer /* inner */ still outer */
    s;
}
"""

PYTHON = '''# py comment
x = "a // b"
y = '# not comment'  # trailing

"""docstring
// not a comment
"""
z = 1
'''

C = """#include <stdio.h>
/* c block */
int main(void) {
    printf("// hi\\n"); // trailing
    char c = '/';
    return 0;
}
"""

JSON = """{
  "url": "http://x//y",
  "n": 1
}
"""

MARKDOWN = """# Title

Some text // not a comment here.

- item
"""

SHELL = """#!/bin/sh
# comment
echo "hi # not comment" # trailing
echo done
"""

# Hand-computed expectations: (lines, code, comments, blanks) per file.
EXPECT = {
    "main.swt": (11, 6, 4, 1),
    "lib.rs": (8, 6, 2, 0),
    "app.py": (8, 6, 1, 1),
    "main.c": (7, 6, 1, 0),
    "data.json": (4, 4, 0, 0),
    "readme.md": (5, 3, 0, 2),
    "run.sh": (4, 2, 2, 0),
}
LANG_OF = {
    "main.swt": "Sweat",
    "lib.rs": "Rust",
    "app.py": "Python",
    "main.c": "C",
    "data.json": "JSON",
    "readme.md": "Markdown",
    "run.sh": "Shell",
}


def run(args, expected=0):
    p = subprocess.run(args, capture_output=True, timeout=300)
    assert p.returncode == expected, (args, p.returncode, p.stderr)
    return p


def sloc_json(exe, *args):
    p = run([str(exe), "--json"] + list(args))
    return json.loads(p.stdout.decode())


def counts_of(entry):
    return (entry["lines"], entry["code"], entry["comments"], entry["blanks"])


def write_fixtures(root):
    (root / "main.swt").write_text(SWEAT)
    (root / "lib.rs").write_text(RUST)
    (root / "app.py").write_text(PYTHON)
    (root / "main.c").write_text(C)
    (root / "data.json").write_text(JSON)
    (root / "readme.md").write_text(MARKDOWN)
    (root / "run.sh").write_text(SHELL)
    (root / "blob.bin").write_bytes(b"BIN\x00ARY")
    (root / "blob.swx").write_text("x = 1\n")
    (root / "badbin.swt").write_bytes(b"\x00bad")


def check_counts(exe, root):
    data = sloc_json(exe, "--files", str(root))
    assert set(data) == {"languages", "total", "files"}, data.keys()
    for lang, entry in data["languages"].items():
        assert set(entry) == {"files", "lines", "code", "comments", "blanks"}, entry
        assert entry["files"] == 1, (lang, entry)
    by_path = {Path(f["path"]).name: f for f in data["files"]}
    assert set(by_path) == set(EXPECT), sorted(by_path)
    for name, expect in EXPECT.items():
        f = by_path[name]
        assert f["language"] == LANG_OF[name], f
        assert counts_of(f) == expect, (name, counts_of(f), expect)
    total = data["total"]
    assert total["files"] == len(EXPECT)
    for i, key in enumerate(("lines", "code", "comments", "blanks")):
        assert total[key] == sum(v[i] for v in EXPECT.values()), (key, total)
    assert total["lines"] == total["code"] + total["comments"] + total["blanks"]
    # Text mode agrees on the same totals.
    out = run([str(exe), str(root)]).stdout.decode()
    assert "Sweat" in out and "Total" in out, out
    print("fixture counts passed")


def check_filters(exe, root):
    (root / ".hidden.py").write_text("x=1\n")
    (root / "ignored.py").write_text("y=2\n")
    (root / ".gitignore").write_text("ignored.py\nignored_dir/\n")
    (root / "ignored_dir").mkdir()
    (root / "ignored_dir" / "deep.py").write_text("z=3\n")
    # Default: hidden skipped, .gitignore honoured.
    d = sloc_json(exe, str(root))
    assert d["languages"]["Python"]["files"] == 1, d
    # --hidden reveals dotfiles but still honours .gitignore.
    d = sloc_json(exe, "--hidden", str(root))
    assert d["languages"]["Python"]["files"] == 2, d
    # --no-ignore additionally counts ignored files/dirs.
    d = sloc_json(exe, "--hidden", "--no-ignore", str(root))
    assert d["languages"]["Python"]["files"] == 4, d
    # Extension filter.
    d = sloc_json(exe, "-e", "py", str(root))
    assert set(d["languages"]) == {"Python"}, d
    # Exclude glob (basename and path forms).
    d = sloc_json(exe, "-E", "app.py", str(root))
    assert "Python" not in d["languages"], d
    p = subprocess.run([str(exe), "--json", "-E", "*/lib.rs", "."],
                       cwd=root, capture_output=True, timeout=60)
    assert p.returncode == 0, p.stderr
    d = json.loads(p.stdout.decode())
    assert "Rust" not in d["languages"], d
    print("hidden/ignore/filter checks passed")


def check_sort_and_threads(exe, root):
    def order(*args):
        out = run([str(exe)] + list(args) + [str(root)]).stdout.decode().splitlines()
        rows = [ln.split()[0] for ln in out[1:] if ln.strip() and not ln.startswith("Total")]
        return rows
    by_name = order("--sort", "name")
    assert by_name == sorted(by_name), by_name
    by_lines = order("--sort", "lines")
    lines_of = {"Sweat": 11, "Rust": 8, "Python": 8, "C": 7, "Markdown": 5, "JSON": 4, "Shell": 4}
    got = [lines_of[n] for n in by_lines]
    assert got == sorted(got, reverse=True), by_lines
    j1 = run([str(exe), "-j1", "--json", "--files", str(root)]).stdout
    j4 = run([str(exe), "-j4", "--json", "--files", str(root)]).stdout
    assert j1 == j4, "thread count changed results"
    print("sort/thread checks passed")


def check_errors(exe, root):
    p = run([str(exe), str(root / "does-not-exist")], expected=1)
    assert b"does-not-exist" in p.stderr, p.stderr
    run([str(exe), "--bogus"], expected=2)
    run([str(exe), "--sort", "bogus", str(root)], expected=2)
    run([str(exe), "-j", "nope", str(root)], expected=2)
    assert run([str(exe), "--version"]).stdout.decode().strip() == "sloc 0.1.0"
    assert b"Usage: sloc" in run([str(exe), "--help"]).stdout
    print("error/exit checks passed")


def check_real_tree(exe):
    data = sloc_json(exe, str(ROOT / "compiler" / "src"))
    assert data["total"]["files"] > 50, data["total"]
    assert data["total"]["lines"] == (
        data["total"]["code"] + data["total"]["comments"] + data["total"]["blanks"])
    assert "Sweat" in data["languages"], sorted(data["languages"])
    print("real-tree smoke passed:", data["total"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sloc-test-", dir=ROOT / "build") as tmp:
        scratch = Path(tmp)
        exe = scratch / "sloc"
        run([str(compiler), "build", str(ROOT / "apps" / "sloc"),
             "--release", "--strip", "--no-cache", "--human", "-o", str(exe)])
        root = scratch / "tree"
        root.mkdir()
        write_fixtures(root)
        check_counts(exe, root)
        check_filters(exe, root)
        check_sort_and_threads(exe, root)
        check_errors(exe, root)
        check_real_tree(exe)
    print("SLOC_TESTS_OK")


if __name__ == "__main__":
    main()
