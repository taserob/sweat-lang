"""Compare interleaved saturating I32 updates with scalar execution and Python."""
import argparse
from pathlib import Path
import random
import shutil
import subprocess
import tempfile

SOURCE = """@forbid(unsafe)
module pairs
use std.io (println)
fn main() io {
  var data = [VALUES]
  var changed = START
  for _ in 0..3 {
    for i in 0usize..Nusize {
      let off = 4usize * i
      let da = data[off + 2usize]
      let db = data[off + 3usize]
      var a = data[off] + da
      var b = data[off + 1usize] + db
      var flag = false
      if a < 0i32 || a > 23i32 {
        if a < 0i32 { a = 0i32 } else { a = 23i32 }
        data[off + 2usize] = -da
        flag = true
      }
      if b < 0i32 || b > 19i32 {
        if b < 0i32 { b = 0i32 } else { b = 19i32 }
        data[off + 3usize] = -db
        flag = true
      }
      data[off] = a
      data[off + 1usize] = b
      if flag { changed += 1 }
    }
  }
  println("{changed}")
  for i in 0usize..SIZEusize { println("{data[i]}") }
}
"""


def reference(rows, reverse, count):
    result = [list(row) for row in rows]
    total = 17
    for _ in range(3):
        for row in result:
            clipped = False
            for i, ceiling in enumerate([23, 19]):
                value = row[i] + row[i + 2]
                row[i] = min(max(value, 0), ceiling)
                if row[i] != value:
                    clipped = True
                    if reverse:
                        row[i + 2] *= -1
            total += clipped and count
    return [total] + [v for row in result for v in row]


def check(compiler, root, rows, reverse=True, count=True, trap=False, start=17, mismatch=False):
    def literal(v):
        return "(-2147483647i32 - 1i32)" if v == -2**31 else f"{v}i32"

    values = ", ".join(literal(v) for row in rows for v in row)
    source = SOURCE.replace("VALUES", values).replace("Nusize", f"{len(rows)}usize")
    source = source.replace("SIZEusize", f"{4 * len(rows)}usize").replace("START", str(start))
    if not reverse:
        source = "\n".join(line for line in source.splitlines() if "] = -d" not in line)
    if not count:
        source = "\n".join(line for line in source.splitlines() if "flag" not in line)
    if mismatch:
        source = source.replace("a = 23i32", "a = 22i32")
    src = root / "test.swt"
    src.write_text(source)
    results = []
    for extra in [[], ["--no-simd"]]:
        binary = root / "test"
        subprocess.run([compiler, "build", src, "--no-cache", "--release", "--strip", "--human",
                        *extra, "-o", binary], check=True, timeout=30)
        asm = subprocess.check_output(["objdump", "-d", binary], text=True)
        assert ("vpmaxsd" in asm) == (not extra and not mismatch and len(rows) >= 4)
        commands = [[binary]]
        qemu = shutil.which("qemu-x86_64") or shutil.which("qemu-x86_64-static")
        if qemu and not extra and not trap:
            commands += [[qemu, "-cpu", cpu, binary] for cpu in ("Nehalem", "Haswell")]
        for cmd in commands:
            run = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if trap:
                assert run.returncode == 101 and "overflow" in run.stderr, run
                results.append(run.stderr.splitlines()[0])
            else:
                assert run.returncode == 0, run
                results.append(list(map(int, run.stdout.split())))
                if not mismatch:
                    assert results[-1] == reference(rows, reverse, count), results[-1]
    assert all(value == results[0] for value in results), results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="build/sweat-stage2")
    compiler = parser.parse_args().compiler
    rng = random.Random(4)
    rows = [(0, 19, 0, 0), (20, 0, 3, -1), (23, 20, 1, 1)]
    rows += [tuple(rng.randrange(-35, 36) for _ in range(4)) for _ in range(34)]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for n in (3, 4, 5, 10, 15, 36):
            check(compiler, root, rows[:n])
        for rev in (True, False):
            for count in (True, False):
                check(compiler, root, rows, rev, count)
        check(compiler, root, rows, mismatch=True)
        check(compiler, root, rows, start=2**63 - 1, trap=True)
        for row in [(2**31 - 1, 0, 1, 0), (0, 0, 0, -2**31), (-2**31, 0, -1, 0)]:
            check(compiler, root, rows[:7] + [row], trap=True)
    print("Interleaved I32 updates passed clamping, counting, tails, fallback and overflow")


if __name__ == "__main__":
    main()
