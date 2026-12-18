"""Validate std.io bounded delimiter reads across arbitrary refill boundaries."""
from pathlib import Path
import argparse
import json
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/record_check.swt"
NODE = shutil.which("node")
QEMU = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
WASI = """
const {WASI} = require("node:wasi");
const wasi = new WASI({version:"preview1"});
const mod = new WebAssembly.Module(require("node:fs").readFileSync(process.argv[1]));
wasi.start(new WebAssembly.Instance(mod, wasi.getImportObject()));
"""
DATA = b"\0\1\0\x80\xff\xffabcd|ABCD" + b"z" * 32769 + b"|X\r\nY\ntail"


def check_writer(compiler, tmp, flags, runner):
    # Exercise the shared record writer independently of the narrower
    # range of repeat lengths emitted by CLI query plans.
    project = Path(tmp) / "repeat_check"
    src = project / "src"
    src.mkdir(parents=True, exist_ok=True)
    (project / "sweat.json").write_text(json.dumps({
        "name": "repeat_check", "src": "src", "version": "0.0.0",
        "dependencies": {"records": {"path": str(ROOT / "packages/records")}},
    }))
    (src / "main.swt").write_text("""module repeat_check.main
use records (Reader, Writer)
fn main() io fails String {
  var reader = Reader.open("-")?
  let n = (inout reader).fill(10u8)?
  let text = reader.slice(0usize, n)
  var out = Writer.new()
  (inout out).repeat(text, 3usize)?
  (inout out).write("|")?
  (inout out).repeat(text, 5usize)?
  (inout out).flush()?
}
""")
    exe = Path(tmp) / "writer"
    subprocess.run([compiler, "build", project, "--no-cache", "--human", "-o", exe, *flags],
                   check=True, timeout=120)
    for n in (0, 17, 65535, 65536, 65537, 131071, 131072, 262144, 262145):
        word = (b"abcDEFg" * (n // 7 + 1))[:n]
        out = subprocess.check_output([*runner, exe], input=word, timeout=30)
        assert out == word * 3 + b"|" + word * 5, (n, len(out))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat")
    args = ap.parse_args()
    modes = [("native", ["--release"], []), ("debug", ["--no-opt", "--features", "leak-check"], [])]
    if QEMU:
        modes.append(("arm", ["--target", "aarch64-linux", "--release"], [QEMU]))
    if NODE:
        modes.append(("wasm", ["--target", "wasm32", "--release"], [NODE, "--no-warnings", "-e", WASI]))
    with tempfile.TemporaryDirectory(prefix="record-check-") as tmp:
        src = Path(tmp) / "check.swt"
        exe = Path(tmp) / "app"
        for mode, flags, runner in modes:
            for cap in (1, 4, 5, 31, 64, 65536):
                src.write_text(FIXTURE.read_text().replace("with_capacity(0, 4usize)", f"with_capacity(0, {cap}usize)"))
                subprocess.run([args.compiler.resolve(), "build", src, "--no-cache", "--forbid-unsafe",
                                "--human", "-o", exe, *flags], check=True, timeout=120)
                out = subprocess.check_output([*runner, exe], input=DATA, timeout=30)
                if out.strip() != b"records ok":
                    raise ValueError(f"{mode} buffer {cap}: {out!r}")
            if mode != "wasm":
                check_writer(args.compiler.resolve(), tmp, flags, runner)
            print(f"PASS {mode} binary records, bounded copies, aliases, empty input, EOF and recovery")


if __name__ == "__main__":
    main()
