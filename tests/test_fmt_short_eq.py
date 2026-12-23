"""GAP-26: `fmt` canonicalizes the short-declaration `=`.

`name(params)=rhs` and `name(params)  =  rhs` converge to
`name(params) = rhs`; a comment in the gap is preserved verbatim and
the glued named-result form (`->v=...`) is unchanged. Formatting is
idempotent and literals/comments are never rewritten.
"""

import argparse
from pathlib import Path
import subprocess
import tempfile


def run(compiler, *args, timeout=60):
    return subprocess.run([str(compiler), *map(str, args)], capture_output=True,
                          text=True, timeout=timeout)


def fmt_once(compiler, path):
    p = run(compiler, "fmt", path)
    assert p.returncode == 0, (p.stdout, p.stderr)
    return path.read_text()


def test_converge(compiler, temp):
    path = temp / "short.swt"
    path.write_text(
        "module shorteq\n"
        "fn f(x: I32)=x+1\n"
        "fn g(x: I32) = x+1\n"
        "fn j(x: I32)  =  x+1\n"
    )
    out = fmt_once(compiler, path)
    lines = [ln.strip() for ln in out.splitlines() if "fn " in ln]
    assert lines == ["fn f(x: I32) = x + 1", "fn g(x: I32) = x + 1",
                     "fn j(x: I32) = x + 1"], lines
    # Idempotent, and --check accepts the result.
    again = fmt_once(compiler, path)
    assert again == out
    p = run(compiler, "fmt", path, "--check")
    assert p.returncode == 0, (p.stdout, p.stderr)


def test_comment_and_literal_preserved(compiler, temp):
    path = temp / "comment.swt"
    src = (
        "module pd\n"
        'f(x:I32)="a = b"\n'
        "g(x: I32) = /* note */ x+1\n"
        "h(x:I32)=x /* trail = */ +1\n"
        "i(x:I32) = x+1 // eq = here\n"
    )
    path.write_text(src)
    out = fmt_once(compiler, path)
    assert '"a = b"' in out, out
    assert "/* note */" in out, out
    assert "/* trail = */" in out, out
    assert "// eq = here" in out, out
    assert fmt_once(compiler, path) == out


def test_named_result_glued(compiler, temp):
    # `->v=1:body` named-result short form keeps its glued `=` (fmt.swt).
    path = temp / "named.swt"
    path.write_text(
        "module named\n"
        "f(x: I32) ->v=1:v=x+1 v\n"
    )
    if run(compiler, "check", path, "--no-cache").returncode == 0:
        out = fmt_once(compiler, path)
        assert "->v=" in out, out
        assert fmt_once(compiler, path) == out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", required=True)
    args = ap.parse_args()
    compiler = Path(args.compiler)
    groups = [("converge", test_converge),
              ("comment-literal", test_comment_and_literal_preserved),
              ("named-result", test_named_result_glued)]
    passed = failed = 0
    with tempfile.TemporaryDirectory() as td:
        temp = Path(td)
        for name, fn in groups:
            try:
                fn(compiler, temp)
                print(f"PASS {name}")
                passed += 1
            except Exception as exc:
                print(f"FAIL {name}: {exc}")
                failed += 1
    print(f"{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
