"""Live pipeline and child status regressions. Add --bench for local timings."""
from pathlib import Path
from select import select
from statistics import median
import subprocess as sp
import sys
import tempfile
import time

BIN = Path(__file__).resolve().parents[1] / 'build'


def run(name, *args, data=b'', status=0):
    result = sp.run([BIN / name, *args], input=data, capture_output=True, timeout=5)
    assert result.returncode == status, result
    return result


def test_live_dispatch():
    # Hold two workers until explicitly released. The third must wait for a slot.
    worker = """
import os, sys, time
print(sys.argv[2], flush=True)
for _ in range(500):
    if os.path.exists(sys.argv[1]):
        break
    time.sleep(.01)
"""
    with tempfile.TemporaryDirectory() as tmp:
        gate = Path(tmp) / 'release'
        with sp.Popen([BIN / 'sxargs', '-0', '-n1', '-P2', sys.executable,
                       '-c', worker, gate], stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0) as p:
            try:
                p.stdin.write(b'a\0b\0')
                seen = set()
                for _ in range(2):
                    assert select([p.stdout], [], [], 3)[0]
                    seen.add(p.stdout.readline())
                assert seen == {b'a\n', b'b\n'}
                p.stdin.write(b'c\0')
                assert not select([p.stdout], [], [], .1)[0]
            finally:
                gate.touch()
            assert p.communicate(timeout=3)[0] == b'c\n'
            assert p.returncode == 0


def test_reaping():
    for parallel in ('-P1', '-P3'):
        with sp.Popen([BIN / 'sxargs', parallel, '-n1', 'sh', '-c', 'exit 255'],
                      stdin=sp.PIPE) as p:
            p.stdin.write(b'a\npartial')
            p.stdin.flush()
            assert p.wait(timeout=3) == 124
    with tempfile.TemporaryDirectory() as tmp:
        done = Path(tmp) / 'done'
        with sp.Popen([BIN / 'sxargs', '-P2', '-n1', 'sh', '-c',
                       'sleep .05; touch "$0"', done], stdin=sp.PIPE, stderr=sp.PIPE) as p:
            p.stdin.write(b'first\ninvalid\0')
            p.stdin.flush()
            assert p.wait(timeout=3) == 1
            assert done.exists()
        run('sxargs', done, data=b'hi', status=126)
    run('sxargs', '-0', 'true', data=b'a' * 131072, status=1)
    data = b'x' * 131071 + b'\0\xff'
    assert run('sxargs', '-0', 'printf', '%s', data=data).stdout == data.replace(b'\0', b'')


def test_status():
    for name, args in [('stime', []), ('stimeout', ['1']), ('swatch', ['-e'])]:
        run(name, *args, 'sh', '-c', 'kill -TERM $$', status=143)
        run(name, *args, 'missing-sweat-command', status=127)
    run('sxargs', '-P2', 'sh', '-c', 'kill -TERM $$', status=125)
    for seconds in ['.', '.0001', '-1', '1.1.1', '99999999999999']:
        run('stimeout', seconds, 'true', status=2)
        run('swatch', '-n', seconds, '-c', '1', 'true', status=2)
    run('stimeout', '.03', 'sh', '-c', 'trap "exit 0" TERM; while :; do :; done', status=124)


def benchmark():
    names = b'file with spaces\0' * 8192
    for name, args, data in [
        ('sxargs', ['-0', '-n256', '-P4', '/bin/true'], names),
        ('xargs', ['-0', '-n256', '-P4', '/bin/true'], names),
        ('stime', ['/bin/true'], b''),
        ('stimeout', ['1', '/bin/true'], b''),
        ('timeout', ['1', '/bin/true'], b''),
        ('swatch', ['-c', '10', '-n', '0', '/bin/true'], b''),
    ]:
        elapsed = []
        for _ in range(10):
            start = time.perf_counter_ns()
            exe = name if name in ('xargs', 'timeout') else BIN / name
            sp.run([exe, *args], input=data, capture_output=True, check=True, timeout=10)
            elapsed.append((time.perf_counter_ns() - start) / 1e6)
        print(f'{name} {median(elapsed[1:]):.2f} ms')


if __name__ == '__main__':
    test_live_dispatch()
    test_reaping()
    test_status()
    print('PASS live dispatch, worker limit, early exit, argument bounds and child status')
    if '--bench' in sys.argv:
        benchmark()
