"""Exercise analytics --postgres with private stdin and a temporary local cluster."""

import argparse
from contextlib import contextmanager
import html
import json
import os
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = b'chart-fixture-only$secret'
SQL = "SELECT 'north' AS category, 'sales' AS series, 3.25 AS value"


@contextmanager
def cluster(bindir, work):
    data = work / 'pgdata'
    pwfile = work / 'pgpass'
    pwfile.write_bytes(PASSWORD + b'\n')
    pwfile.chmod(0o600)
    subprocess.run([bindir / 'initdb', '-D', data, '--auth=scram-sha-256',
                    '--username=chart_fixture', '--pwfile', pwfile, '--no-sync',
                    '--locale=C', '--encoding=UTF8'], check=True, timeout=30,
                   stdout=subprocess.DEVNULL)
    pwfile.unlink()
    sock = work / '.s.PGSQL.5432'
    with subprocess.Popen([bindir / 'postgres', '-D', data, '-k', work, '-p', '5432',
                           '-c', 'listen_addresses=', '-c', 'log_min_messages=fatal',
                           '-c', 'unix_socket_permissions=0700'], cwd=work,
                          stderr=subprocess.DEVNULL) as server:
        try:
            for _ in range(200):
                assert server.poll() is None
                pid = data / 'postmaster.pid'
                if sock.exists() and pid.exists() and pid.read_text().rstrip().endswith('ready'):
                    break
                time.sleep(.02)
            else:
                raise AssertionError('isolated server did not start')
            yield sock
        finally:
            server.terminate()
            server.wait(timeout=10)


def dataset(page):
    match = re.search(r'<div id="dataset" hidden>(.*?)</div>', page.decode(), re.S)
    assert match, 'missing embedded dataset'
    return json.loads(html.unescape(match.group(1)))[3]


def exercise(runner, work, socket=None, bench=False):
    folder = work / 'config'
    folder.mkdir(exist_ok=True)
    config = folder / 'pg.json'
    statement = folder / 'report.sql'
    settings = {'socket': str(socket or work / 'absent'), 'peer_uid': os.getuid(),
                'user': 'chart_fixture', 'database': 'postgres', 'sql': statement.name}

    def run(sql=SQL, secret=PASSWORD + b'\n', *, error=None, static=False, output=None, **kw):
        statement.write_text(sql)
        config.write_text(json.dumps({**settings, **kw}))
        args = [*runner, '--postgres']
        if static:
            args.append('--static')
        args.append(config)
        if output:
            args.append(output)
        result = subprocess.run(args, cwd=work, input=secret, capture_output=True, timeout=15)
        for private in [PASSWORD, b'chart_fixture', b'private-sql-marker']:
            assert private not in result.stdout + result.stderr, 'private data in diagnostic or page'
        if error:
            assert result.returncode == 1 and not result.stdout and error in result.stderr, (
                result.returncode, result.stderr[:300])
        else:
            assert result.returncode == 0 and not result.stderr, (result.returncode, result.stderr)
        return result.stdout

    if socket is None:
        for bad in [{'socket': 'relative'}, {'peer_uid': -1}, {'peer_uid': 2**32},
                    {'params': [False]}, {'max_rows': 0}, {'max_rows': 16777217},
                    {'max_rows': '5'}, {'password': 'private-sql-marker'},
                    {'user': ''}, {'params': ['abc\0def']}, {'params': ['x'] * 257}]:
            run(error=b'config', **bad)
        # The largest valid config must still reach the secret reader.
        run(secret=b'', params=[None] * 256, max_rows=1, error=b'private stdin')
        for secret in [b'', b'\n', b'a\nb\n', b'0123\0foo', b'\xff', b'x' * 257,
                       b'x' * 257 + b'\r\n']:
            run(secret=secret, error=b'private stdin')
        # Do not accept a password from an echoing terminal.
        master, slave = os.openpty()
        try:
            p = subprocess.run([*runner, '--postgres', config], stdin=slave,
                               capture_output=True, timeout=5)
            assert p.returncode == 1 and b'private stdin' in p.stderr and not p.stdout
        finally:
            os.close(master)
            os.close(slave)
        config.write_text('{"user":"duplicate",' + json.dumps(settings)[1:])
        p = subprocess.run([*runner, '--postgres', config], input=b'', capture_output=True, timeout=5)
        assert p.returncode == 1 and b'config' in p.stderr and not p.stdout
        run('DELETE FROM public.orders', error=b'SELECT')
        run('SELECT 1' + ' ' * 65536, error=b'64 KiB')
        return

    run(secret=b'bad-password\n', error=b'authentication')
    run(peer_uid=os.getuid() + 1, error=b'peer')
    query = """SELECT current_setting('transaction_read_only') AS category,
                      current_setting('search_path') AS series, 3.25 AS value"""
    assert dataset(run(query, secret=PASSWORD))[0][:4] == ['on', 'pg_catalog, pg_temp', 1, 3.25]
    tricky = "a'; SELECT 4; -- 東京 </div><script>fail()</script>"
    query = """WITH samples AS (SELECT generate_series(1, $2::int) AS n)
               SELECT $1::text AS category, coalesce($3::text,'sales') AS series,
                      n * 0.5 AS value FROM samples;"""
    page = run(query, secret=PASSWORD + b'\r\n', params=[tricky, '65538', None])
    assert b'<script>fail()</script>' not in page
    n = 65538
    assert dataset(page) == [[tricky, 'sales', n, n * (n + 1) / 4, (n + 1) / 4,
                             (n + 1) / 4, (n - n // 20) / 2, .5, n / 2]]
    run(query, params=['x', '4097', None], max_rows=4096, error=b'row limit')
    assert dataset(run(query, params=['x', '4096', None], max_rows=4096))[0][2] == 4096
    run(query, params=['x', '2', None], max_rows=1, error=b'row limit')
    two = """SELECT (n % 2)::text AS category, 'sales' AS series, n AS value
             FROM generate_series(1, 4) AS n ORDER BY n"""
    assert dataset(run(two)) == [['1', 'sales', 2, 4, 2, 2, 3, 1, 3],
                                 ['0', 'sales', 2, 6, 3, 3, 4, 2, 4]]
    # Resolve names before reading each batch. The categories share a
    # cache slot and exercise the full comparison after reordering.
    reordered = """SELECT n AS value, 'sales' AS series,
                          CASE WHEN n % 2 = 1 THEN 'a11xy' ELSE 'a22xy' END AS category
                   FROM generate_series(1, 4098) AS n ORDER BY n"""
    assert [g[:4] for g in dataset(run(reordered))] == [
        ['a11xy', 'sales', 2049, 2049**2], ['a22xy', 'sales', 2049, 2049*2050]]
    run(SQL.replace('series', 'category'), error=b'columns')
    run(SQL + ', 1 AS extra', error=b'columns')
    assert b'<td>3.25</td>' in run(static=True)
    for field in ['NULL', "'NaN'", "'Infinity'", "'not a number'"]:
        run(SQL.replace('3.25', field), error=b'PostgreSQL')
    run(SQL + ' WHERE FALSE', error=b'empty')
    run(SQL.replace('category', 'unexpected'), error=b'columns')
    run(SQL + '; SELECT 2', error=b'query failed')
    run(SQL.replace('3.25', "'private-sql-marker'::int"), error=b'query failed')
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        output = Path(tmp)
        run(SQL + ' WHERE FALSE', error=b'empty', output=output)
        assert not list(output.iterdir())
        assert run(output=output) == b''
        assert dataset((output / 'index.html').read_bytes())[0][:4] == ['north', 'sales', 1, 3.25]
    if bench:
        sql = """SELECT (n % 100)::text AS category, 'sales' AS series, n AS value
                 FROM generate_series(1, $1::int) AS n"""
        times = []
        for _ in range(4):
            start = time.perf_counter()
            page = run(sql, params=['1000000'])
            times.append(time.perf_counter() - start)
            groups = dataset(page)
            assert len(groups) == 100 and all(g[2] == 10000 for g in groups)
            assert sum(g[3] for g in groups) == 500000500000
        print(f'{1e6 / median(times[1:]):,.0f} rows/s from PostgreSQL through HTML rendering')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    parser.add_argument('--bindir', type=Path, help='directory containing initdb and postgres')
    parser.add_argument('--aarch64', action='store_true', help='also run under QEMU AArch64')
    parser.add_argument('--bench', action='store_true', help='time a million rows in release mode')
    args = parser.parse_args()
    bindir = args.bindir
    if bindir is None and shutil.which('initdb') and os.getuid():
        bindir = Path(shutil.which('initdb')).parent
    if bindir and not os.getuid():
        parser.error('initdb requires an unprivileged account')
    if not bindir and args.bench:
        parser.error('--bench requires a local server')
    with tempfile.TemporaryDirectory(prefix='chart-pg-') as name:
        work = Path(name)
        programs = []
        targets = [('debug', [], ['--no-opt', '--features', 'leak-check']),
                   ('release', [], ['--release', '--strip'])]
        if args.aarch64:
            qemu = shutil.which('qemu-aarch64-static') or shutil.which('qemu-aarch64')
            if not qemu:
                parser.error('--aarch64 requires QEMU')
            targets.append(('arm', [qemu], ['--release', '--target', 'aarch64-linux']))
        for kind, prefix, flags in targets:
            exe = work / kind
            subprocess.run([args.compiler.resolve(), 'build', ROOT / 'examples/analytics', '--no-cache',
                            '--human', '-o', exe, *flags], check=True, timeout=60)
            runner = [*prefix, exe]
            exercise(runner, work)
            programs.append((kind, runner))
        if bindir:
            with cluster(bindir.resolve(), work) as sock:
                for kind, runner in programs:
                    exercise(runner, work, sock, args.bench and kind == 'release')
    print('PostgreSQL chart checks passed. Live server:', bindir or 'skipped (use --bindir)')


if __name__ == '__main__':
    main()
