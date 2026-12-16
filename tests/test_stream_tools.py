"""Exercise streaming tools against coreutils with C locale byte semantics."""
import argparse
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
ENV = dict(os.environ, LC_ALL="C", POSIXLY_CORRECT="1")


def run(cmd, data=b"", status=0, out=subprocess.PIPE):
    p = subprocess.run(cmd, input=data, stdout=out, stderr=subprocess.PIPE,
                       env=ENV, timeout=15)
    assert p.returncode == status, (cmd, p.returncode, p.stderr[:200])
    return p.stdout


def checks(base, tmp):
    wc, cat = base / 'swc', base / 'scat'
    rng = random.Random(7842)
    a = tmp / 'a file'
    b = tmp / 'b'
    a.write_bytes(b'x' * 131071 + b'abc\tword\x0b' + bytes(range(256)) * 1025)
    b.write_bytes(b'partial\n\x00line\t')
    for tool in [wc, cat]:
        assert run([tool, '--help'])
        assert run([tool, '--version'])
        run([tool, '--bad'], status=2)
        run([tool, tmp], status=1)
    for data in [b'', b'x', b'\x0b\r\n\x00', a.read_bytes(), b'Z' * 300000,
                 *[rng.randbytes(n) for n in (7, 8, 9, 4095, 8193, 131072, 262151)]]:
        assert run([cat], data) == data
        for flag in [[], ['-lw'], ['-wc'], ['-lc'], ['--bytes'], ['--words'], ['--lines']]:
            assert run([wc, *flag], data).split() == run(['wc', *flag], data).split(), flag
    parts = ['--', a, '-', b, '-']
    assert run([cat, *parts], b'stdin') == run(['cat', *parts], b'stdin')
    assert run([wc, *parts], b'stdin').split() == run(['wc', *parts], b'stdin').split()
    # Check the six whitespace bytes independently of the reference CLI.
    for n in [0, 1, 7, 8, 9, 127, 4095, 131071, 131072, 131073]:
        blob = b'x' * n + bytes(range(256)) * 10
        assert int(run([wc, '-w'], blob)) == len(blob.split())
    for tool in [wc, cat]:
        with open('/dev/full', 'wb') as out:
            run([tool, b], status=1, out=out)
    assert run([cat, tmp/'missing', b], status=1) == b.read_bytes()
    before = b.read_bytes()
    alias = tmp / 'alias'
    os.link(b, alias)
    with b.open('ab') as out:
        run([cat, alias], status=1, out=out)
    assert b.read_bytes() == before
    with b.open('ab') as out:
        run([cat, a], out=out)
    assert b.read_bytes() == before + a.read_bytes()
    print('PASS C-locale counts, binary streams, mixed files/stdin, append, aliases and I/O failures')


def bench(base, tmp):
    path = tmp / 'text'
    path.write_bytes(b'one two three four five six seven eight nine ten here and there\n' * 1100000)
    print(path.stat().st_size, 'bytes, warm-cache median ms, output to /dev/null')
    for name, flags in [('wc', []), ('wc', ['-l']), ('cat', [])]:
        commands = [[base / ('s'+name), *flags, path], [name, *flags, path]]
        if name == 'wc':
            assert run(commands[0]).split() == run(commands[1]).split()
        else:
            with (tmp / 'copy').open('wb') as out:
                run(commands[0], out=out)
            assert (tmp / 'copy').read_bytes() == path.read_bytes()
        results = [[], []]
        for i in range(16):
            for idx in ([1, 0] if i % 2 else [0, 1]):
                start = time.perf_counter_ns()
                subprocess.run(commands[idx], env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True, timeout=15)
                elapsed = time.perf_counter_ns() - start
                if i:
                    results[idx].append(elapsed)
        print(name, *flags, 'Sweat / coreutils', *(round(statistics.median(x)/1e6, 3) for x in results))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin', type=Path, default=ROOT/'build')
    parser.add_argument('--bench', action='store_true')
    args = parser.parse_args()
    if not __debug__:
        parser.error('requires Python assertions')
    with tempfile.TemporaryDirectory() as td:
        checks(args.bin, Path(td))
        if args.bench:
            bench(args.bin, Path(td))
