"""Independent Linux checks for the native compiler and emitted executables."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def memcheck_command(log):
    # Valgrind serializes native threads. Fair scheduling also lets the mapping
    # test's start barrier make progress on a heavily loaded test host.
    return ["valgrind", "--tool=memcheck", "--fair-sched=yes", "--scheduling-quantum=5000",
            "--track-origins=yes", "--track-fds=yes", "--error-exitcode=97", f"--log-file={log}"]


def verify_report(log):
    report = log.read_text()
    fds = re.search(r"FILE DESCRIPTORS: (\d+) open \((\d+) inherited\)", report)
    if "ERROR SUMMARY: 0 errors" not in report or not fds or fds[1] != fds[2]:
        raise RuntimeError(report)
    print(f"{log.stem} passed Memcheck and descriptor checks")


def check(log, *cmd):
    result = subprocess.run([*memcheck_command(log), *cmd], cwd=ROOT, timeout=150,
                            text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError((cmd, result.returncode, result.stdout, result.stderr, log.read_text()))
    verify_report(log)
    return result.stdout.strip()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    if not shutil.which("valgrind"):
        parser.error("Install Valgrind or put its executable on PATH")
    compiler = args.compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-valgrind-") as tmp:
        root = Path(tmp)
        for case in ("reactor", "stress", "mappings"):
            exe = root / case
            build = [compiler, "build", ROOT / f"tests/concurrency/{case}.swt",
                     "--no-cache", "--release", "--human", "-o", exe]
            if case == "reactor":
                check(root / "compiler.log", *build)
            else:
                subprocess.run(build, cwd=ROOT, check=True, timeout=60)
            output = check(root / f"{case}.log", exe)
            if case == "mappings":
                assert re.fullmatch(r"mappings [1-9]\d* 3456", output), output
            else:
                assert output == "stress ok", output
    print("Default allocator checks passed. Run make check-security for individual allocation and race controls.")


if __name__ == "__main__":
    main()
