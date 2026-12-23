"""Exercise host-selected Wasm exports at the actual JS and WASI boundaries."""
import argparse
from pathlib import Path
import tempfile

from test_backends import NODE, make_pkg, run_cmd, run_wasm_wasi


LIB = """@forbid(unsafe)
use std.io (println)
use std.time (monotonic_ns)
use std.base64 (encode)

export "C" fn add(x: Int) -> Int { x + 1 }
export "C" fn apply(x: Int) -> Int {
  let xs = List.from([x, 4])
  xs.fold(0, fn(acc, v) { acc + add(v) })
}
export "C" fn twice(x: I32) -> I32 { x * 2i32 }
export "C" fn clock() io -> U64 { monotonic_ns() }
export "C" fn report() io { println(encode(b"export-only-data")) }
"""

CHECK = """
const assert = require("node:assert/strict");
const [path, names, imports] = process.argv.slice(1);
const bytes = require("node:fs").readFileSync(path);
assert(WebAssembly.validate(bytes));
const mod = new WebAssembly.Module(bytes);
assert.deepEqual(WebAssembly.Module.exports(mod).map(x => x.name).sort(),
                 ["memory", ...names.split(",")].sort());
assert.deepEqual(WebAssembly.Module.imports(mod).map(x => x.name).sort(),
                 imports ? imports.split(",").sort() : []);
const wasi = new (require("node:wasi").WASI)({version: "preview1"});
const e = new WebAssembly.Instance(mod, imports ? wasi.getImportObject() : {}).exports;
if (e.twice) assert.equal(e.twice(-21), -42);
if (e.apply) {
  for (let n=-256n; n<=256n; n++) assert.equal(e.apply(n), n+6n);
  assert.throws(() => e.apply(9223372036854775807n), WebAssembly.RuntimeError);
}
"""


def main(cc):
    with tempfile.TemporaryDirectory() as tmp:
        pkg = make_pkg(tmp, "tools", LIB, kind="lib")
        out = Path(tmp) / "app.wasm"
        for mode in ("--release", "--no-opt"):
            def build(*flags, names, imports=""):
                result = run_cmd([cc, "build", pkg, "--target", "wasm32", mode,
                                  "--cache-dir", str(Path(tmp) / "cache"), "-o", out, *flags])
                assert result.returncode == 0, result.stderr
                check = run_cmd([NODE, "--no-warnings", "-e", CHECK, out, names, imports])
                assert check.returncode == 0, check.stderr
                return out.read_bytes()

            full = dict(names="add,apply,twice,clock,report", imports="clock_time_get,fd_write")
            before = build(**full)
            selected = build("--wasm-exports", "apply,twice", names="apply,twice")
            assert len(selected) < len(before)
            assert b"export-only-data" in before and b"export-only-data" not in selected
            assert selected == build("--wasm-exports=twice,apply", names="apply,twice")
            build("--wasm-exports=clock", names="clock", imports="clock_time_get")
            assert before == build("--wasm-exports", full["names"], **full)
            assert before == build(**full)
            print(f"{mode}: {len(before)} -> {len(selected)} bytes, 2 -> 0 WASI imports")

        for args in (["build", pkg, "--wasm-exports", "add"],
                     ["check", pkg, "--target", "wasm32", "--wasm-exports=add"],
                     ["build", pkg, "--target", "wasm32", "--wasm-exports=add", "--wasm-exports=twice"],
                     *[["build", pkg, "--target", "wasm32", "--wasm-exports=" + names]
                       for names in ("", "memory", "add,", ",add", "add,,twice", "add,add", "add,missing", "ADD")]):
            result = run_cmd([cc, *args, "-o", out])
            assert result.returncode in (1, 2), (args, result)
            assert out.read_bytes() == before

        app = make_pkg(tmp, "app", LIB + '\nfn main() io { println("{add(41)}") }\n')
        result = run_cmd([cc, "build", app, "--target", "wasm32", "--wasm-exports=twice", "-o", out])
        assert result.returncode == 0, result.stderr
        check = run_cmd([NODE, "--no-warnings", "-e", CHECK, out, "twice,_start", "fd_write"])
        assert check.returncode == 0, check.stderr
        result = run_wasm_wasi(str(out))
        assert result.returncode == 0 and result.stdout == "42\n", result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default="build/sweat-stage2")
    main(parser.parse_args().compiler.resolve())
