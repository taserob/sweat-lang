"""Sweat 1.1.7 contextual loop prefixes: `simd for`, `par for`, `par simd for`.

The prefixes build the ordinary `NK_EX_FOR` node with FOR_SIMD/FOR_PAR
flags. Unproved forms reach E0661, `simd`/`par` keep other identifier uses,
and a prefix split across lines (or separated by `;`) is never a prefix.
Formatting preserves the prefix spellings and is idempotent.
"""

import argparse
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(compiler, *args, timeout=120):
    return subprocess.run([str(compiler), *map(str, args)], capture_output=True,
                          text=True, timeout=timeout)


def check(compiler, path):
    p = run(compiler, "check", path, "--no-cache")
    return p.returncode, p.stdout + p.stderr


def write(temp, name, text):
    path = temp / name
    path.write_text(text)
    return path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = ap.parse_args().compiler

    ok_cases = {
        # Stepped range, count with `=`, and indexed forms, all prefixed.
        "forms": """module main
fn main() {
  var t: Int = 0
  simd for i in 0..5 by 2 { t += i }
  par for i = 3 { t += i * 10 }
  par simd for i, x in [10, 20, 30] { t += x }
}
""",
        # Short-function colon body and nested bare bodies.
        "nested": """module main
qsum n->v=0:par simd for i=n v+=i
fn main() {
  var t: Int = 0
  for i in 3 simd for j in 3 t += 1
  while t < 100 par for k in 2 t += 10
  let s = qsum(4)
  t += s
}
""",
        # `simd`/`par` as ordinary names: fields, a function, a parameter,
        # loop patterns, and plain expression/assignment uses.
        "names": """module main
struct Box { simd: Int, par: Int }
fn simd(x: Int) -> Int { x + 1 }
fn addpar(par: Int) -> Int { par + simd(10) }
fn main() {
  var b = Box(simd: 3, par: 4)
  var t: Int = b.simd + b.par + addpar(100)
  for simd in [5, 6] { t += simd }
  for par in [1, 2] { t += par }
  var dst = [0usize; 2]
  simd for par in 0usize..2usize { dst[par] = par }
}
""",
    }
    with tempfile.TemporaryDirectory() as directory:
        temp = Path(directory)
        for name, text in ok_cases.items():
            path = write(temp, name + ".swt", text)
            rc, out = check(compiler, path)
            if name == "names":
                assert rc == 0, (name, out)
            else:
                assert rc == 1 and "E0661" in out and "E0200" not in out, (name, out)

        rejects = {
            # Wrong order, repeats, and non-prefix words are not prefixes.
            "order": ("simd par for", "E0200"),
            "repeat_simd": ("simd simd for", "E0200"),
            "repeat_par": ("par par for", "E0200"),
            "wrong_word": ("foo for", "E0200"),
            "compile_time": ("comptime par simd for", "E0200"),
        }
        for name, (prefix, code) in rejects.items():
            path = write(temp, name + ".swt",
                         "module main\nfn main() { var n: Int = 3; "
                         f"{prefix} i in n {{ }} }}\n")
            rc, out = check(compiler, path)
            assert rc == 1 and code in out, (name, rc, out)

        # Line breaks matter: a bare `simd` on its own line is an ordinary
        # expression statement (unused value), not a loop prefix.
        path = write(temp, "split.swt", """module main
fn main() {
  var simd: Int = 1
  simd
  for i in 3 { }
}
""")
        rc, out = check(compiler, path)
        assert rc == 1 and "E0650" in out, (rc, out)

        # Like a plain `for`, a prefixed loop in argument position keeps
        # the E0220 extraction rule.
        path = write(temp, "arg.swt", """module main
fn g(x: Int) -> Int { x }
fn main() { var n: Int = 3; let v = g(simd for i in n { n }); }
""")
        rc, out = check(compiler, path)
        assert rc == 1 and "E0220" in out, (rc, out)

        # Independent loops can use both separators.
        path = write(temp, "run.swt", """module main
use std.io (println)
fn main() io -> Unit {
  let a = [96, 20, 30]
  var b = [0; 3]
  var c = [0; 3]
  simd for i in 0usize..3usize { b[i] = a[i] }
  par for i = 0usize..3usize { c[i] = b[i] }
  par simd for i in 0usize..3usize { b[i] = c[i] }
  println(String.from_int(b[0usize]))
}
""")
        binary = temp / "run"
        p = run(compiler, "build", path, "--no-cache", "-o", binary)
        assert p.returncode == 0, (p.stdout, p.stderr)
        p = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        assert (p.returncode, p.stdout) == (0, "96\n"), (p.returncode, p.stdout, p.stderr)

        # Formatting: prefixes keep one space, short/nested forms survive,
        # and formatting is idempotent and check-clean.
        path = write(temp, "fmt.swt", """module main
qsum n->v=0:par  simd   for i=n v+=i
fn main() {
  var t: Int = 0
  simd    for i in 0..5 by 2 { t+=i }
  par simd for i, x in [10,20] { t+=x }
  for i in 3 simd for j in 3 t+=1
  t += qsum(3)
}
""")
        p = run(compiler, "fmt", path)
        assert p.returncode == 0, (p.stdout, p.stderr)
        out = path.read_text()
        assert "par simd for i=n" in out, out
        assert "simd for i in 0..5 by 2 { t += i }" in out, out
        assert "par simd for i, x in [10, 20]" in out, out
        assert "for i in 3 simd for j in 3 t += 1" in out, out
        p = run(compiler, "fmt", path)
        assert p.returncode == 0 and path.read_text() == out, out
        p = run(compiler, "fmt", path, "--check")
        assert p.returncode == 0, (p.stdout, p.stderr)
        rc, err = check(compiler, path)
        assert rc == 1 and "E0661" in err and "E0200" not in err, err

    print("for-prefix syntax, identifier preservation, and formatting checked")


if __name__ == "__main__":
    main()
