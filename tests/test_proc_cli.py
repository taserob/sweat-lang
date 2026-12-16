"""Run from the repository root after building sps, stopmon and sfree."""

import argparse
import os
import statistics
import subprocess
import sys
import time
import tempfile
import threading
from pathlib import Path

ENV = dict(os.environ, LC_ALL="C", HOME="/nonexistent", XDG_CONFIG_HOME="/nonexistent")
PS = "build/sps"
TOP = "build/stopmon"
FREE = "build/sfree"


def run(*args, status=0):
    result = subprocess.run(args, capture_output=True, text=True, env=ENV, timeout=10)
    assert result.returncode == status, (args, result)
    if status == 0:
        assert not result.stderr, result
    return result.stdout.splitlines()


def test_memory():
    for option in ("-k", "-m", "-g"):
        actual = run(FREE, option)
        expected = run("free", option)
        assert actual[0].split() == expected[0].split()
        for line, reference in zip(actual[1:], expected[1:], strict=True):
            assert line.split()[:2] == reference.split()[:2]
            values = list(map(int, line.split()[1:]))
            baseline = list(map(int, reference.split()[1:]))
            # Concurrent allocations can change the gauges between reads.
            for a, b in zip(values, baseline, strict=True):
                assert abs(a - b) <= max(1, values[0] // 20), (line, reference)
            assert 0 <= values[0] - values[1] - values[-1] <= 1


def test_processes():
    # Include a ')' and control byte in comm, then keep one CPU busy.
    code = """from pathlib import Path
Path('/proc/self/comm').write_text('busy ) job\\t')
buf = bytearray(8 << 20)
print('ready', flush=True)
while True: pass
"""
    with subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE) as child:
        try:
            assert child.stdout.readline() == b"ready\n"
            pid = str(child.pid)
            monitor = [TOP, "-b", "-n", "5", "--interval-ms", "80", "--limit", "10000"]
            with tempfile.TemporaryFile(mode="w+") as output:
                with subprocess.Popen(monitor, stdout=output) as proc:
                    while proc.poll() is None:
                        run(sys.executable, "-c", "pass")
                    assert proc.returncode == 0
                output.seek(0)
                frames = output.read().splitlines()
            assert sum(line.startswith("Tasks:") for line in frames) == 5
            rows = [line.split("\t") for line in frames if line.startswith(pid + "\t")]
            assert len(rows) == 5 and all(row[-1] == "busy ) job?" for row in rows)
            cpu = statistics.mean(float(row[3]) for row in rows)
            assert 0 < cpu < 150, rows
            sample = run(PS, "-p", pid)[1].split("\t")
            ref = run("ps", "-p", pid, "-o", "pid=,ppid=,s=,pcpu=,rss=")[0].split()
            assert sample[:2] == ref[:2] == [pid, str(os.getpid())]
            assert abs(float(sample[3]) - float(ref[3])) < 15
            # stat RSS uses approximate kernel page counters. procps uses status.
            rss = int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[21])
            assert int(sample[4]) == rss * os.sysconf("SC_PAGE_SIZE") // 1024
            assert abs(int(sample[4]) - int(ref[4])) < 8192
            top = run("top", "-b", "-n", "2", "-d", "0.2", "-p", pid)
            last = [line.split() for line in top if line.split()[:1] == [pid]][-1]
            assert float(last[8]) > 0 and abs(int(last[5]) - int(rows[-1][4])) < 8192
        finally:
            child.kill()
    for cmd in (PS, "ps"):
        assert len(run(cmd, "-p", pid, status=1)) == 1
    assert run(TOP, "-p", pid, "--interval-ms", "1")[0].startswith("Tasks: 0 ")


def test_options():
    for cmd, reference in ((PS, "ps"), (TOP, "top"), (FREE, "free")):
        assert "Usage" in run(cmd, "--help")[0]
        assert Path(cmd).name in run(cmd, "--version")[0]
        for tool in (cmd, reference):
            run(tool, "--bogus", status=1)
    run(TOP, "-n", "0", status=1)
    run(PS, "-p", "oops", status=1)
    assert len(run(TOP, "--limit", "1", "--interval-ms", "5")) == 3


def churn(done):
    while not done.is_set():
        subprocess.run([sys.executable, "-c", "import time; time.sleep(0.02)"], check=True)


def benchmark():
    for args in ([PS, "-e"], ["ps", "-e", "-o", "pid,ppid,s,pcpu,rss,comm"],
                 [FREE, "-k"], ["free", "-k"],
                 [TOP, "-b", "--interval-ms", "100"], ["top", "-b", "-n", "2", "-d", "0.1"]):
        times = []
        for _ in range(7):
            start = time.perf_counter()
            run(*args)
            times.append(1000 * (time.perf_counter() - start))
        print(" ".join(args), f"{statistics.median(times):.3f} ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", action="store_true")
    options = parser.parse_args()
    test_options()
    test_memory()
    test_processes()
    print("process CLI checks passed")
    if options.bench:
        done = threading.Event()
        worker = threading.Thread(target=churn, args=(done,))
        worker.start()
        try:
            benchmark()
        finally:
            done.set()
            worker.join()
