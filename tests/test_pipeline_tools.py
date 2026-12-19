"""C-locale differential tests for native pipeline tools, with opt-in timings."""
import argparse
import os
from pathlib import Path
import random
from statistics import median
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
ENV = dict(os.environ, LC_ALL="C")
BIN = ROOT / "build"


def check(tool, args, data=b"", reference=None):
    reference = reference or tool[1:]
    cmd = [BIN / tool, *args]
    def invoke(exe):
        return subprocess.run([exe, *args], input=data, capture_output=True, timeout=30, env=ENV)
    a, b = invoke(cmd[0]), invoke(reference)
    assert bool(a.returncode) == bool(b.returncode) and a.stdout == b.stdout, (
        cmd, a.returncode, b.returncode, len(a.stdout), len(b.stdout),
        a.stdout[:100], b.stdout[:100], a.stderr[:250])
    return a.stdout


def project(tmp):
    a, b = tmp / 'a', tmp / 'b'
    a.write_bytes(b'one\tx\tthree\n\n\tnull\x00\nno tabs\n1\t\t3\r\nfinal\t')
    b.write_bytes(b'x\ny\n\nz\n')
    data = a.read_bytes() + b'x' * 500000 + b'\t\x00z\n'
    for opts in [['-f1,3'], ['-f', '3,1,1-2'], ['-f2-', '-s'], ['-f-2'],
                 ['-d', 'x', '-f2'], ['-d', '', '-f1,3'], ['-z', '-f2'],
                 ['-f0'], ['-f2-1'], ['-f', '-'], ['-f', 'a'], ['-d:', '-f1', a, b]]:
        check('scut', opts, data)
    for opts in [[], ['-s'], ['-z', a, b], ['-d', r'\0,', a, b, a], ['-s', '-d', ':,', a, b],
                 [a, b], ['-', '-'], ['-', b, '-'], ['-d', '', '-', '-'], ['-d:', a, '-']]:
        check('spaste', opts, data)
    rng = random.Random(23)
    for width in [0, 1, 7, 8, 9, 15, 16, 31, 512]:
        data = b'\n'.join(b'\t'.join(b'x'*rng.randrange(width+1)
                                   for _ in range(rng.randrange(1, 10))) for _ in range(80))
        for sel in ['1,2', '4,2', '3,3', '5,9', '1-3,2-4,6-', '10-']:
            check('scut', ['-s', '-f'+sel], data)
    for n in (1, 2, 5):
        check('spaste', ['-']*n, b'ab\ncd\n'*100000 + b'z')
    print('PASS field selections, binary separators, large records, serial and parallel paste')


def ordered(tmp):
    rng = random.Random(4501)
    many = b''.join((b'k%d\t%d\n' % (rng.randrange(100), rng.randrange(4))) for _ in range(6000))
    data = b'\n\rx\n\0a\nb\xff\nx\n' + many + b'Z'*280000
    for options in [[], ['-ru'], ['-u'], ['-r'], ['-S4K'], ['-S8K', '-ru']]:
        check('ssort', options, data, 'sort')
    for options in [[], ['-c'], ['-d'], ['-u'], ['-cu'], ['-z']]:
        check('suniq', options, data + b'\na\na\nb\n\n\na', 'uniq')
    print('PASS ordering, forced multi-level spills, adjacent duplicates and counts')


def ends(tmp):
    a = tmp / 'log'
    for data in [b'', b'\n', b'\n\n', b'A\n\x00\r\nlast', b'AA\x00\x00B', b'x'*32767+b'\n'+b'y'*32768+b'\n\nend']:
        a.write_bytes(data)
        for opts in [[], ['-n1'], ['-n', '0'], ['-n', '2'], ['-z', '-n1']]:
            for tool in ['shead', 'stail']:
                check(tool, opts, data)
                check(tool, [*opts, a])
        check('shead', ['-c', '5'], data)
    check('shead', ['-q', '-c2', '-', '-'], b'abcdefgh')
    fifo = tmp/'named.fifo'
    os.mkfifo(fifo)
    with subprocess.Popen([BIN/'stail', '-n2', fifo], stdout=subprocess.PIPE) as p:
        try:
            with fifo.open('wb') as fp:
                fp.write(b'skip\nkeep\npartial')
            got, _ = p.communicate(timeout=5)
            assert p.returncode == 0 and got == b'keep\npartial', (p.returncode, got)
        finally:
            if p.poll() is None:
                p.kill()
    import select
    a.write_bytes(b'old\nlast\n')
    with subprocess.Popen([BIN/'stail', '-F', '-n1', a], stdout=subprocess.PIPE) as p:
        try:
            def receive(expected):
                assert select.select([p.stdout], [], [], 5)[0], expected
                assert os.read(p.stdout.fileno(), 1024) == expected
            receive(b'last\n')
            with a.open('ab') as fp:
                fp.write(b'new')
            receive(b'new')
            a.write_bytes(b't\n')
            receive(b't\n')
            a.rename(tmp/'old')
            a.write_bytes(b'rotated\n')
            receive(b'rotated\n')
        finally:
            p.terminate()
    print('PASS head and tail on pipes and files, append, truncation and rotation')


def transform(tmp):
    subprocess.run([BIN / "sweat-stage2", "test", ROOT / "tests/fixtures/prefix-check",
                    "--sanitize", "--human"], check=True, timeout=30)
    data = b'x\nno\x00yes\n\n' + b'xxxxy' * 100000 + b'\nx\nx'
    for expr in ['s/x/z/g', 's/x/z/', 's#xx#new#g', 's/xy//g', 's/^unmatched/foo/']:
        check('ssed', [expr], data, 'sed')
    for opts in [['a-z','A-Z'], ['-d', r'\000-\010'], ['a-c','X'], ['0-9','x']]:
        check('stranslate', opts, bytes(range(256))*2200, 'tr')
    for a, b in [('A-Z','a-z'), ('a-z','A-Z'), ('a-c','A-C'), ('0-9','x'),
                 (r'\001-\077',r'\201-\277'), ('a','b'), ('x','x')]:
        for n in [1023, 1024, 1025, 8195, 131071, 131072, 131073]:
            check('stranslate', [a, b], (bytes(range(256))*513)[:n], 'tr')
    for pat in ['a-e', '0-9', r'\000-\010', 'aeio', 'z']:
        for n in [255, 256, 257, 1024, 8195, 131072]:
            check('stranslate', ['-d', pat], (bytes(range(256))*513)[:n], 'tr')
    print('PASS literal expressions, nonoverlap, octal ranges, deletion and binary data')


def commands(tmp):
    names = b'one two\0a\nb\0\0c\0d\0'
    check('sxargs', ['-0', '-n2', 'printf', '[%s]'], names, 'xargs')
    check('sxargs', ['-0r', 'echo'], b'', 'xargs')
    def run(tool, *args, data=b'', expected=0):
        p = subprocess.run([BIN/tool, *args], input=data, capture_output=True, timeout=5)
        assert p.returncode == expected, (tool, args, p)
        return p
    assert sorted(run('sxargs', '-0', '-P2', '-n1', 'echo', data=b'x\0a\0b\0c\0').stdout.split()) == [b'a', b'b', b'c', b'x']
    run('sxargs', '-0', 'false', data=names, expected=123)
    run('sxargs', '-0', '-n1', 'sh', '-c', 'exit 255', data=names, expected=124)
    run('sxargs', '-P257', 'echo', expected=2)
    run('sxargs', 'no-such-cli-sweat-command', expected=127)
    p = run('stime', 'echo', 'hello')
    assert p.stdout == b'hello\n' and int(p.stderr.split()[1]) > 0
    run('stime', 'sh', '-c', 'exit 17', expected=17)
    assert run('swatch', '-n', '0', '-c', '3', 'echo', 'a').stdout == b'a\n'*3
    run('swatch', '-e', 'false', expected=1)
    run('stimeout', '1', 'true')
    run('stimeout', '0', 'false', expected=1)
    run('stimeout', '.03', 'sleep', '2', expected=124)
    run('stimeout', '-k', '.01', '.05', 'sh', '-c', 'trap "" TERM; exec sleep 2', expected=124)
    print('PASS NUL batches, parallel commands, child status, timing, repeat and deadline escalation')


def bench_translate(path, options):
    data = path.read_bytes()
    check('stranslate', options, data, 'tr')
    times = [[], []]
    with path.open('rb') as f:
        for i in range(10):
            for k in ([1, 0] if i % 2 else [0, 1]):
                f.seek(0)
                start = time.perf_counter_ns()
                subprocess.run([[BIN/'stranslate', 'tr'][k], *options], stdin=f,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                               check=True, timeout=30, env=ENV)
                if i:
                    times[k].append(time.perf_counter_ns()-start)
    print('stranslate', *options, 'vs tr', *(round(median(row)/1e6, 3) for row in times), 'ms')


def benchmark(tool, args, reference=None):
    reference = reference or tool[1:]
    check(tool, args, reference=reference)
    times = [[], []]
    for i in range(10):
        for k in ([0, 1] if i % 2 else [1, 0]):
            start = time.perf_counter_ns()
            subprocess.run([[BIN/tool, reference][k], *args], env=ENV, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, check=True, timeout=60)
            if i:
                times[k].append(time.perf_counter_ns()-start)
    print(tool, 'vs', reference, *(round(median(row)/1e6, 3) for row in times), 'ms')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--bench', action='store_true')
    args = parser.parse_args()
    if not __debug__:
        parser.error('requires assertions')
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        project(tmp)
        ordered(tmp)
        ends(tmp)
        transform(tmp)
        commands(tmp)
        if args.bench:
            path = tmp / 'rows'
            path.write_bytes(b'key\tvalue\tother\tstatus\n' * 250000)
            benchmark('scut', ['-f1,3', path])
            benchmark('spaste', [path, path])

            benchmark('shead', ['-n', '10000', path])
            benchmark('stail', ['-n', '10000', path])
            benchmark('suniq', ['-c', path])
            benchmark('ssed', ['s/value/large/g', path], 'sed')
            keys = tmp / 'keys'
            rng = random.Random(23)
            keys.write_bytes(b''.join(b'key%d\n'%rng.randrange(10000) for _ in range(150000)))
            benchmark('ssort', ['-u', keys], 'sort')
            bench_translate(path, ['a-z', 'A-Z'])
            bench_translate(path, ['-d', 'a-e'])
