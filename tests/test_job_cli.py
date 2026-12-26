"""Live pipeline and child status regressions. Add --bench for local timings."""
import os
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
    worker = r"""
import os, sys, time
# With PYTHONUNBUFFERED, print can interleave the two workers' newlines.
os.write(1, (sys.argv[2] + "\n").encode())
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
                assert seen == {b'a\n', b'b\n'}, seen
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


def test_resolve():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        bad_dir, good_dir, link_dir, link_good_dir, dir_dir = (
            root / 'bad', root / 'good', root / 'link', root / 'link-good',
            root / 'dir')
        for path in (bad_dir, good_dir, link_dir, link_good_dir, dir_dir):
            path.mkdir()
        bad = bad_dir / 'tool'
        good = good_dir / 'tool'
        bad.write_text('#!/bin/sh\necho earlier\n')
        good.write_text('#!/bin/sh\necho later\n')
        bad.chmod(0o644)
        good.chmod(0o755)
        bad_link = link_dir / 'tool'
        os.symlink('../bad/tool', bad_link)
        os.symlink('../good/tool', link_good_dir / 'tool')
        (dir_dir / 'tool').mkdir(mode=0o755)
        base_path = f'{root / "missing"}:{bad_dir}:{good_dir}:/usr/bin:/bin'
        env = dict(os.environ, PATH=base_path)
        result = sp.run([BIN / 'sxargs', 'tool'], input=b'x\n',
                        capture_output=True, timeout=5, env=env)
        assert (result.returncode, result.stdout) == (0, b'later\n'), result
        result = sp.run([BIN / 'stime', 'tool'], input=b'',
                        capture_output=True, timeout=5, env=env)
        assert (result.returncode, result.stdout) == (0, b'later\n'), result

        # A symlink to a non-executable file is skipped like the target itself.
        link_env = dict(os.environ, PATH=f'{link_dir}:{good_dir}:/usr/bin:/bin')
        result = sp.run([BIN / 'sxargs', 'tool'], input=b'x\n',
                        capture_output=True, timeout=5, env=link_env)
        assert (result.returncode, result.stdout) == (0, b'later\n'), result

        # Executable directories are not commands; executable symlinks are.
        for path, expected in [
            (f'{dir_dir}:{good_dir}:/usr/bin:/bin', (0, b'later\n')),
            (f'{link_good_dir}:/usr/bin:/bin', (0, b'later\n')),
        ]:
            result = sp.run([BIN / 'sxargs', 'tool'], input=b'x\n',
                            capture_output=True, timeout=5,
                            env=dict(os.environ, PATH=path))
            assert (result.returncode, result.stdout) == expected, result

        # Found only non-executable on PATH: still a launch failure (126).
        bad_env = dict(os.environ, PATH=str(bad_dir))
        result = sp.run([BIN / 'sxargs', 'tool'], input=b'x\n',
                        capture_output=True, timeout=5, env=bad_env)
        assert result.returncode == 126, result
        result = sp.run([BIN / 'stime', 'tool'], input=b'',
                        capture_output=True, timeout=5, env=bad_env)
        assert result.returncode == 126, result

        # Absent PATH command, absent explicit path and non-executable explicit path.
        missing_env = dict(os.environ, PATH=str(root / 'missing'))
        for tool, args, expected in [
            ('sxargs', ['no-such-sweat-job-command'], 127),
            ('sxargs', [str(root / 'missing' / 'tool')], 127),
            ('sxargs', [str(bad)], 126),
            ('stime', ['no-such-sweat-job-command'], 127),
            ('stime', [str(root / 'missing' / 'tool')], 127),
            ('stime', [str(bad)], 126),
        ]:
            result = sp.run([BIN / tool, *args], input=b'x\n',
                            capture_output=True, timeout=5, env=missing_env)
            assert result.returncode == expected, (tool, args, result)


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
    test_resolve()
    print('PASS live dispatch, worker limit, early exit, argument bounds, child status and path resolution')
    if '--bench' in sys.argv:
        benchmark()
