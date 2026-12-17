"""Long left-associative expressions must compile within the host stack budget."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile


def sum_program(count):
    funcs = "\n".join(f"fn part{i}(x: U64) -> U64 {{ x % 1024u64 + {i+1}u64 }}"
                      for i in range(count))
    calls = " + ".join(f"part{i}(1027u64)" for i in range(count))
    return f"""module chains
{funcs}
fn score() -> U64 {{ {calls} }}
fn main() {{
  assert score() == {3 * count + count * (count + 1) // 2}u64
}}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        src, exe = Path(tmp) / "chains.swt", Path(tmp) / "chains"

        def build(program, *flags):
            src.write_text(program)
            subprocess.run([args.compiler, "build", src, "--human", "--no-cache",
                            *flags, "-o", exe], check=True, timeout=30)

        for n in (32, 60, 70, 96, 128):
            for opt in ("--no-opt", "--release"):
                build(sum_program(n), opt)
                subprocess.run([exe], check=True, timeout=5)

        for target in ("aarch64-linux", "macos-aarch64", "windows-x64", "wasm32"):
            build(sum_program(128), "--target", target, "--release")
            if target == "aarch64-linux":
                qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
                if qemu:
                    subprocess.run([qemu, exe], check=True, timeout=10)
            if target == "wasm32" and shutil.which("node"):
                subprocess.run(["node", "--no-warnings", "-e", """
                    const wasi = new (require("node:wasi").WASI)({version:"preview1"});
                    WebAssembly.instantiate(require("node:fs").readFileSync(process.argv[1]),
                        {wasi_snapshot_preview1:wasi.wasiImport}).then(r => wasi.start(r.instance));
                """, exe], check=True, timeout=10)

        # A balanced tree or a reordered evaluation would change the result.
        terms = "".join(f" - next({i})" for i in range(1, 129))
        build(f"""module chains
var calls: Int = 0
fn next(i: Int) -> Int {{
  calls += 1
  assert calls == i
  i
}}
fn main() {{
  let result = 10000{terms}
  assert result == 1744
  assert calls == 128
}}
""", "--release")
        subprocess.run([exe], check=True, timeout=5)

        # Reassociation must not hide the intermediate overflow.
        build("module chains\nfn add(x: U8) -> U8 { x + 1u8 - 1u8" +
              " + 0u8" * 100 + " }\nfn main() { assert add(255u8) == 255u8 }\n", "--release")
        result = subprocess.run([exe], capture_output=True, timeout=5)
        assert result.returncode == 101 and b"overflow" in result.stderr, result

        for expr in (" + ".join(["1"] * 512), "(" * 80 + "1" + ")" * 80):
            src.write_text("module chains\nfn value() -> Int { " + expr + " }\n")
            result = subprocess.run([args.compiler, "check", src, "--human"],
                                    capture_output=True, timeout=10)
            assert result.returncode == 1 and b"E0204" in result.stderr, result
    print("Long operator chains, evaluation order, overflow and depth diagnostics passed")


if __name__ == "__main__":
    main()
