"""End-to-end native property generation, failure reduction and replay."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROUNDTRIP = """use std.base64 (encode, decode)

@cfg(test)
fn fuzz_base64(input: Bytes) -> Bool {
  let restored = decode(encode(input)) else Bytes.empty()
  if restored.len() != input.len() { return false }
  var i = 0usize
  while i < input.len() {
    if restored[i] != input[i] { return false }
    i += 1usize
  }
  true
}
"""


def exercise(compiler, root):
    target = root / "props.swt"

    def run(*args, code=0, cmd="test", path=target):
        p = subprocess.run([compiler, cmd, path, *args], cwd=root, text=True,
                           capture_output=True, timeout=20)
        assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
        return p

    def fuzz(*args, code=0, path=target):
        p = run("--fuzz", "--json", *args, code=code, path=path)
        return [json.loads(row) for row in p.stdout.splitlines()]

    target.write_text(ROUNDTRIP)
    summary, = fuzz("--forbid-unsafe", "--deny-unused-must-use")
    assert summary == dict(kind="fuzz", ok=True, name="main.fuzz_base64", cases=1000, seed=1)
    fuzz("--input", "fF" * 4096)

    target.write_text("""use std.io (println)
fn __fuzz_entry() -> Unit { assert false }
fn main() -> Unit { assert false }
test "regular" { assert true }
fn fuzz_len(data: Bytes) -> Bool { data.len() < 3usize }
pub fn fuzz_magic(data: Bytes) -> Bool {
  data.len() < 2usize || data[0usize] != 170u8 || data[1usize] != 255u8
}
fn fuzz_crash(data: Bytes) -> Bool {
  if data.len() > 0usize { assert data[0usize] < 128u8 }
  true
}
fn fuzz_log(data: Bytes) io -> Bool {
  if data.len() > 1usize {
    let b = data[0usize]
    println("first={b}")
  }
  true
}
fn fuzz_empty(data: Bytes) -> Bool { data.len() > 0usize }
""")
    ordinary = json.loads(run("--json").stdout)
    assert ordinary["passed"] == 1 and ordinary["failed"] == 0, ordinary
    records = fuzz("--seed", "0", "--cases", "12", code=1)
    assert len(records) == 5, records
    info = {r["name"]: r for r in records}
    length = info["main.fuzz_len"]
    assert length["cases"] == 5 and length["input"] == "000000" and length["original_bytes"] == 4096
    trap = info["main.fuzz_crash"]
    assert trap["exit_code"] == 101 and trap["input"] == "80" and trap["reason"] == "exit"
    empty = info["main.fuzz_empty"]
    assert not empty["ok"] and empty["input"] == ""
    assert info["main.fuzz_log"]["ok"]
    for failure in (length, trap, empty):
        replay, = fuzz("--filter", failure["name"], "--input", failure["input"], code=1)
        assert replay["input"] == failure["input"] and replay["reason"] == failure["reason"]
    magic, = fuzz("--filter=magic", "--input", "AAffCAFE00", code=1)
    assert magic["original_bytes"] == 5 and magic["input"] == "aaff"
    msg = run("--fuzz", "--human", "--filter", "empty", "--input", "", code=1)
    assert '--fuzz --filter main.fuzz_empty --input ""' in msg.stdout
    traces = []
    for seed in (0, 0, 2**64 - 1):
        p = run("--fuzz", "--filter", "log", "--json", "--seed", str(seed), "--cases", "24")
        assert json.loads(p.stdout)["seed"] == seed
        assert p.stderr.count("first=") > 5
        traces.append(p.stderr)
    assert traces[0] == traces[1] != traces[2]

    for args in [("--seed", "-1"), ("--seed", str(2**64)), ("--cases", ""), ("--cases", "1000001"),
                 ("--cases", "0"), ("--input", "0"), ("--input", "xz"), ("--input", "00" * 4097),
                 ("--input", "", "--seed", "0"), ("--input", "00", "--cases", "1"),
                 ("--seed", "1", "--seed", "1"), ("--filter", "missing"), ("--cases",),
                 ("--workspace",), ("--stage0",), ("--affected",), ("--coverage",)]:
        run("--fuzz", *args, code=2)
    run("--seed", "0", code=2)
    run("--fuzz", cmd="check", code=2)
    target.write_text("fn fuzz_wrong(input: Int) -> Bool { true }\n")
    run("--fuzz", code=1)
    target.write_text('test "ordinary" { assert true }\n')
    run("--fuzz", code=2)

    # Only run properties in the requested package, even when a dependency
    # declares one with the same name.
    for package in ["lib_a", "client"]:
        spec = {"name": package}
        if package == "client":
            spec["dependencies"] = {"lib_a": {"path": "../lib_a"}}
        pkg = root / package
        (pkg / "src").mkdir(parents=True)
        (pkg / "sweat.json").write_text(json.dumps(spec))
    (root / "lib_a/src/lib.swt").write_text(
        "module lib_a\npub fn value() -> Int { 7 }\nfn fuzz_local(x: Bytes) -> Bool { false }\n")
    (root / "client/src/lib.swt").write_text(
        "module client\nuse lib_a (value)\nfn fuzz_local(x: Bytes) -> Bool { value() == 7 }\n")
    local, = fuzz("--cases", "3", path=root / "client")
    assert local["name"] == "client.fuzz_local"

    target.write_text("fn fuzz_hang(data: Bytes) -> Bool {\n  while true { }\n  true\n}\n")
    hung, = fuzz("--cases", "1", code=1)
    assert hung["reason"] == "timeout" and hung["input"] == ""


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    with tempfile.TemporaryDirectory() as tmp:
        exercise(parser.parse_args().compiler.resolve(), Path(tmp))
    print("Native fuzz generation, filtering, shrinking, replay and timeout tests passed")
