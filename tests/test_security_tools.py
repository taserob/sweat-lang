"""Calibrate third-party checks on Linux x86-64 with passing and failing controls."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from test_race import PROGRAM
from test_sanitize import HEADER, VALID

ROOT = Path(__file__).resolve().parents[1]


def run(*args, status=0):
    result = subprocess.run(args, text=True, capture_output=True, timeout=150)
    if result.returncode != status:
        raise RuntimeError((args, result.returncode, result.stdout, result.stderr))
    return result


def security(cc, *args, status=0):
    result = run(cc, "security", *args, "--json", status=status)
    data = json.loads(result.stdout)
    assert data["kind"] == "security" and data["ok"] == (status == 0), data
    checks = {r["name"]: r["exit_code"] for r in data["checks"]}
    assert checks and len(checks) == len(data["checks"]), data
    assert all(v == 0 for v in checks.values()) == data["ok"], checks
    return checks, result.stderr


def hardening(cc, tmp, inject):
    hello = tmp / "hello"
    for flag in ("--hardened", "--valgrind"):
        for conflict in [("--target", "aarch64"), ("--emit-obj",), ("--incremental",)]:
            run(cc, "build", ROOT / "examples/hello", flag, *conflict, "-o", hello, status=2)
            assert not hello.exists()
    # A literal-only hello uses a frameless fast path. Exercise a real frame.
    src = tmp / "frame.swt"
    src.write_text('module main\nuse std.io (println)\nfn main() io {\n'
                   '  let item = Box.new(42)\n  assert item.get() == 42\n  println("Hello, world!")\n}\n')
    run(cc, "build", src, "--hardened", "--release", "-o", hello)
    assert run(hello).stdout.strip() == "Hello, world!"
    assert "_SW_probe" in run("nm", hello).stdout
    elf = run("readelf", "-lW", hello).stdout
    assert "INTERP" not in elf and "RWE" not in elf and "GNU_STACK" in elf
    if inject:
        for fault, status in [("getrandom:error=EIO", 101), ("getrandom:retval=4", 101),
                              ("mprotect:error=EACCES", 101), ("getrandom:error=EINTR", 0)]:
            p = run("strace", "-qq", "-e", "trace=getrandom,mprotect", "-e",
                    f"inject={fault}:when=1", hello, status=status)
            assert "INJECTED" in p.stderr
            if status:
                assert "stack guard failure" in p.stderr and not p.stdout
            else:
                assert "PROT_READ" in p.stderr and p.stdout.strip() == "Hello, world!"
    print("Hardened startup and flag checks passed", flush=True)


def memory(cc, vg, tmp):
    src = tmp / "allocation.swt"
    exe = tmp / "allocation"
    operations = {
        "bounds": ("store_u8(p, 7usize, 1u8); heap_free(p)", "Invalid write"),
        "lifetime": ("heap_free(p); store_u8(p, 0usize, 3u8)", "Invalid write"),
        "leak": ("store_u8(p, 0usize, 1u8)", "definitely lost: 7 bytes"),
    }
    for case, (expression, expected) in operations.items():
        src.write_text("module main\n" + HEADER +
                       "fn main() { unsafe { let p = heap_alloc(7usize); " + expression + " } }\n")
        run(cc, "build", src, "--release", "--valgrind", "-o", exe)
        p = run(vg, "--tool=memcheck", "--leak-check=full", "--error-exitcode=97", exe, status=97)
        assert expected in p.stderr, (case, p.stderr)
    src.write_text("module main\n" + HEADER + VALID.replace('test "valid inputs"', "fn main() io"))
    run(cc, "build", src, "--valgrind", "-o", exe)
    p = run(vg, "--tool=memcheck", "--leak-check=full", "--error-exitcode=97", exe)
    assert "0 bytes in 0 blocks" in p.stderr and "200 allocs, 200 frees" in p.stderr, p.stderr
    print("Memcheck detected bounds, lifetime and leak controls and accepted valid allocations", flush=True)


def race_body(name):
    body = PROGRAM.split('test "' + name + '" {', 1)[1].split("\n}", 1)[0]
    return "{\n" + body + "\n}\n"


def checks(cc, vg, tmp):
    src = tmp / "trusted app.swt"
    suite = tmp / "suite.swt"
    suite.write_text('module main\ntest "smoke" { assert 2 + 2 == 4 }\n')
    preamble = "module main\nuse std.thread (Thread, AtomicInt, SyncChannel, SyncMutex)\nfn main() io "
    names = ["safe mutex handoff", "safe nested spawn and join", "safe publication",
             "safe channel delivery", "safe channel close"]
    funcs = "".join(f"fn case{i}() io " + race_body(name) for i, name in enumerate(names))
    src.write_text(preamble + "{\n" + "".join(f"  case{i}()\n" for i in range(len(names))) + "}\n" + funcs)
    opts = ["--app", src, "--valgrind", vg]
    result, log = security(cc, suite, "--repeat", "2", *opts)
    assert set(result) == {"check", "stress", "sanitize", "race", "hardened-build", "hardened-run",
                           "valgrind-build", "memcheck", "helgrind"}, result
    assert log.count("ERROR SUMMARY: 0 errors") == 2 and "stress runs passed 2" in log, log
    result, _ = security(cc, src, status=1)
    assert result["stress"] != 0  # No tests must never produce a green report.
    result, _ = security(cc, "--app", src, "--valgrind", "/bin/true", status=1)
    assert result["memcheck"] == 125 and result["helgrind"] == 125
    result, _ = security(cc, "--app", src, "--valgrind", tmp / "missing", status=1)
    assert result["memcheck"] == 127 and result["helgrind"] == 127
    run(cc, "security", "--repeat", "0", status=2)
    run(cc, "security", "--valgrind", "relative", status=2)
    # Keep the worker alive until both writes have executed. If the worker
    # exits first, Helgrind can miss the conflict. Both writes precede the
    # handoff on their respective threads, so they remain unordered.
    src.write_text(preamble + race_body("racy box before handoff"))
    result, log = security(cc, *opts, status=1)
    assert result["helgrind"] == 97 and "Possible data race" in log, (result, log)
    src.write_text("module main\nfn main() { loop {} }\n")
    result, _ = security(cc, *opts, "--timeout-ms", "500", status=1)
    assert result["hardened-run"] == 124, result
    print("Helgrind controls, reports, empty suites, tool failures and timeouts passed", flush=True)


def list_handoff(cc, vg, tmp):
    source = ROOT / "tests/concurrency/list_handoff.swt"
    exe = tmp / "list-handoff"
    for mode in ("--release", "--no-opt"):
        run(cc, "build", source, mode, "--hardened", "--valgrind", "--no-cache", "-o", exe)
        cmd = (vg, "--tool=helgrind", "--fair-sched=yes", "--scheduling-quantum=5000",
               "--error-exitcode=97", exe)
        p = run(*cmd)
        assert p.stdout.strip() == "stress ok" and "ERROR SUMMARY: 0 errors" in p.stderr, p.stderr
        p = run(*cmd, "--shared", status=97)
        assert p.stdout.strip() == "stress ok" and "Possible data race" in p.stderr, p.stderr
        # All six mutations must leave the independent box writes unordered.
        assert "ERROR SUMMARY: 6 errors" in p.stderr, p.stderr
    print("Helgrind accepted list reuse and detected unordered writes with retained aliases", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--inject", action="store_true", help="requires strace and permission to trace a child")
    args = parser.parse_args()
    cc = args.compiler.resolve()
    vg = shutil.which("valgrind")
    if not vg:
        parser.error("Valgrind must be on PATH")
    with tempfile.TemporaryDirectory(prefix="sweat-sec-") as directory:
        tmp = Path(directory)
        hardening(cc, tmp, args.inject)
        memory(cc, vg, tmp)
        checks(cc, vg, tmp)
        list_handoff(cc, vg, tmp)
        for name in ("stress", "reactor", "pqc_startup"):
            result, log = security(cc, "--app", ROOT / f"tests/concurrency/{name}.swt", "--valgrind", vg)
            assert log.count("stress ok") == 3, (result, log)
            print(f"{name} passed the hardened, Memcheck and Helgrind runs", flush=True)


if __name__ == "__main__":
    main()
