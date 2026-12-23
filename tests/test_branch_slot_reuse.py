"""Check branch results and the native frame bounds for eligible and ineligible blocks."""
import argparse
import json
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path


def dispatch_src():
    arms = []
    for i in range(60):
        arms.append(f"    {i} {{ var a = [0; 128]; var b = [0; 128]; a[0] = n + {i}; a[127] = {i}; b[3] = a[0] * 2; b[127] = a[127] + 1; a[0] + b[3] + b[127] }}")
    arms.append("    _ { 0 }")
    return ("module branch_dispatch\nuse std.io (println)\n\n@inline(never)\nfn dispatch(n: Int) -> Int {\n  match n {\n" + "\n".join(arms) + "\n  }\n}\n\nfn main() io -> Unit {\n  var s = 0\n  var i = 0\n  while i < 60 { s += dispatch(i); i += 1 }\n  println(\"{s}\")\n}\n")


def escape_src():
    # Check the frame only. A pointer to a block local cannot be
    # dereferenced safely after the end of the block.
    arms = [f"    {i} {{ var a = [0; 128]; a[0] = {i}; unsafe {{ addr_of(a[0]) }} }}"
            for i in range(30)]
    arms.append("    _ { ptr_from_int(0usize) }")
    return ("module branch_escape\nuse std.rt (ptr_from_int)\n"
            "@inline(never)\nfn escape_dispatch(k: Int) unsafe -> RawPtr {\n"
            "  match k {\n" + "\n".join(arms) + "\n  }\n}\n"
            "fn main() unsafe { let _ = escape_dispatch(5) }\n")


def stash_src():
    return """module branch_stash
use std.io (println)
trait Sum { fn sum(ref self) -> Int }
struct Outer { x: Int, y: Int, pad: [Int; 126] }
impl Sum for Outer { fn sum(ref self) -> Int { self.x + self.y } }
var held: Option[dyn Sum] = Option.none
fn stash_global3(inout o: Outer) { held = Option.some(ref o) }
fn f(k: Int) -> Int {
  let r = match k {
    0 { var o = Outer(x: 41, y: 1, pad: [0; 126]); var b = [0; 128]; b[0] = 1; stash_global3(inout o); o.x + b[0] }
    _ { var o = Outer(x: 42, y: 2, pad: [0; 126]); var b = [0; 128]; b[0] = 2; stash_global3(inout o); o.x + b[0] }
  }
  if true { var o2 = Outer(x: 99, y: 0, pad: [0; 126]); o2.pad[0] = 99 }
  if true { var o3 = Outer(x: 55, y: 0, pad: [0; 126]); o3.pad[1] = 55 }
  let hv = held else { return r }
  hv.sum() * 1000 + r
}
fn main() io -> Unit { println("{f(0)} {f(1)}") }
"""


def decline_src():
    def arms(body):
        out = [f"    {i} {{ {body.format(i=i)} }}" for i in range(10)]
        out.append("    _ { 0 }")
        return "\n".join(out)
    iter_arms = arms("var a = [0; 64]; var b = [0; 64]; a[0] = {i}; b[0] = 1; var c = Counter(n: 0, limit: 3); var s = 0; for v in c {{ s += v }}; a[0] + b[0] + s")
    idx_arms = arms("var a = [0; 64]; var b = [0; 64]; a[0] = {i}; b[3] = 7; var s = 0; for v in b {{ s += v }}; a[0] + s")
    list_arms = arms("var a = [0; 64]; var b = [0; 64]; a[0] = {i}; b[0] = 1; a[0] + b[0] + xs[1]")
    str_arms = arms('var t = "hi"; t += "!"; var a = [0; 64]; var b = [0; 64]; a[0] = {i}; b[0] = 1; if t == "hi!" {{ a[0] + b[0] }} else {{ 0 }}')
    tup_arms = arms("let t = ({i}, 2); var a = [0; 64]; var b = [0; 64]; a[0] = {i}; b[0] = 1; a[0] + b[0] + t.0")
    eq_arms = arms("var a = [0; 64]; var b = [0; 64]; a[0] = {i}; b[0] = 1; if a == b {{ 0 }} else {{ a[0] }}")
    return ("module branch_decline\nuse std.io (println)\n\n"
      "struct Counter { n: Int, limit: Int }\n"
      "impl Iterator for Counter { fn next(inout self) -> Option[Int] { if self.n >= self.limit { return Option.none } let v = self.n; self.n += 1; Option.some(v) } }\n\n"
      "@inline(never)\nfn iter_dispatch(k: Int) -> Int { match k {\n" + iter_arms + "\n  } }\n\n"
      "@inline(never)\nfn indexed_dispatch(k: Int) -> Int { match k {\n" + idx_arms + "\n  } }\n\n"
      "@inline(never)\nfn list_dispatch(k: Int) -> Int { var xs: List[Int] = List.empty(); xs.push(10); xs.push(20); xs.push(30); match k {\n" + list_arms + "\n  } }\n\n"
      "@inline(never)\nfn string_dispatch(k: Int) -> Int { match k {\n" + str_arms + "\n  } }\n\n"
      "@inline(never)\nfn tuple_dispatch(k: Int) -> Int { match k {\n" + tup_arms + "\n  } }\n\n"
      "@inline(never)\nfn eq_dispatch(k: Int) -> Int { match k {\n" + eq_arms + "\n  } }\n\n"
      'fn main() io -> Unit { println("{iter_dispatch(2)} {indexed_dispatch(2)} {list_dispatch(2)} {string_dispatch(2)} {tuple_dispatch(2)} {eq_dispatch(2)}") }\n')


def run(cmd, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def frames(compiler, src, target, opt, top=5):
    p = run([compiler, "stack-depth", src, "--target", target, opt, f"--top={top}", "--json"])
    assert p.returncode == 0, (target, opt, p.stdout, p.stderr)
    return {f["short_name"]: f["frame_bytes"] for f in json.loads(p.stdout)["top_frames"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="build/sweat-stage2")
    compiler = Path(ap.parse_args().compiler).resolve()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        def source(name, text):
            path = tmp / f"branch_{name}.swt"
            path.write_text(text)
            return path

        dsrc = source("dispatch", dispatch_src())
        esrc = source("escape", escape_src())
        ssrc = source("stash", stash_src())
        qsrc = source("decline", decline_src())
        p = run([compiler, "check", ssrc, "--no-cache"])
        assert p.returncode == 1 and "E1042" in p.stderr, p
        for arch in ("x86_64", "aarch64"):
            target = f"{arch}-linux"
            runner = []
            if platform.machine() != arch:
                qemu = shutil.which(f"qemu-{arch}-static") or shutil.which(f"qemu-{arch}")
                runner = [qemu] if qemu else None
            for flags in (["--release", "--strip"], ["--no-opt"]):
                opt = flags[0]
                size = frames(compiler, dsrc, target, opt)["dispatch"]
                assert 2048 <= size < 8192, (target, opt, size)
                print(f"{target} {opt}: dispatch frame {size} bytes")
                assert frames(compiler, esrc, target, opt)["escape_dispatch"] > 16384
                fr = frames(compiler, qsrc, target, opt, top=15)
                for kind in ("iter", "indexed", "list", "string", "tuple", "eq"):
                    assert fr[f"{kind}_dispatch"] > 8192, (target, opt, kind, fr)
                for src, want in ((dsrc, "12450\n"), (qsrc, "6 9 23 3 5 2\n")):
                    out = tmp / f"{src.stem}-{target}"
                    p = run([compiler, "build", src, "--target", target, *flags,
                             "--verify-codegen", "--no-cache", "-o", out])
                    assert p.returncode == 0, p
                    if runner is not None:
                        p = run([*runner, out])
                        assert (p.returncode, p.stdout, p.stderr) == (0, want, ""), p
    print("Narrow branch slot reuse checks passed")


if __name__ == "__main__":
    main()
