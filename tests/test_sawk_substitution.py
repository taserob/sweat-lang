"""Differential tests for sawk literal substitutions and final record state."""

import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from test_cli_tools import AWK_CASES, ROOT, csv_rows, run


def check(cwd, sawk):
    def compare(query, data, *files):
        args = ['-F,', query, *files]
        expected = run(cwd, ['awk', *args], data)
        actual = run(cwd, [sawk, *args], data)
        assert actual == expected, (query, data[:64], len(actual), len(expected),
                                    actual[-100:], expected[-100:])

    # A separator can have both anchored and unanchored alternatives.
    # A new search starts at the next field, but ^ stays at byte zero.
    for pattern in ('^x|,', '(^x)|,'):
        compare('BEGIN {FS="' + pattern + '"} {print NF,$1,$2,$3,$4}', b'x1,xx2,3\nx4,x5,6')
        compare('BEGIN {RS="' + pattern + '"} {print NR,$0}', b'x1,xx2,3')
        compare('{n=split($0,f,/' + pattern + '/); print n,f[1],f[2],f[3],f[4]}', b'x1,xx2,3')
    compare('NR==1 {RS="^x|,"} {print NR,length($0),substr($0,1,2)}',
            b'a' * 262143 + b'\nx1,xx2,3')

    # Exercise empty matches, repeated and trailing separators, invalid
    # UTF-8 next to a separator, and changes between records and getline.
    compare('BEGIN {FS="x*"} {print NF,$1,$2,$3}', 'éxäxxγ'.encode())
    compare('BEGIN {FS="[,;]"} {print NF,$1,$2,$3,$4}', b'a,\x80b;c,\n')
    compare('BEGIN {FS="::"} {print NF,$1,$2,$3,$NF}', b'::a::::b::\n' + b'x::' * 1024)
    compare('BEGIN {RS="--"} {print NR,$0; RS="[,;]+"}', b'a--b,,;c;last')
    compare('BEGIN {RS="[,:]+"; while ((getline line)>0) print NR,line}', b'a::b,c::d')
    compare('BEGIN {FS="::"} {print NF,$1,$2; FS="[,;]+"}', b'a::b\nc,,;d')
    for sep in ('//', '/ /', '/::/', '/[,;]+/', '"::"', '""'):
        compare('{n=split($0,f,' + sep + '); print n,f[1],f[2],f[n]}', b'abc\na::b::\na  b\na,b;;c\n\n')
    for name, message in [('FS', b'invalid separator regex'), ('RS', b'invalid record separator regex')]:
        query = 'BEGIN {' + name + '="a["} {print NF}'
        bad = subprocess.run([sawk, query], input=b'row\n', capture_output=True, cwd=cwd, timeout=10)
        assert (bad.returncode, bad.stdout, bad.stderr) == (2, b'', b'sawk: ' + message + b'\n')

    # Exercise all batch plans sharing the literal-pattern classifier.
    for program in AWK_CASES.values():
        compare(program, csv_rows(250))
    end = ' END {print NR,FNR,NF,$0}'
    rng = random.Random(137)
    for width in range(1, 19):
        key = 'abcdefghijklmnoabc'[:width]
        label = ('Z,' * width)[:width]
        query = '{gsub(/' + key + '/,"' + label + '");print}' + end
        # Interleave full, partial, adjacent and false first/last-byte hits.
        fake = key[:1] + '!' * max(0, width-2) + key[-1:]
        parts = [key, key[:-1], fake, key * 3, ',', '\n', '']
        data = ''.join(rng.choice(parts) for _ in range(250)) + key
        compare(query, data.encode())
        compare(query, key.encode() + b'\n')
        compare(query, key[:-1].encode())
    for query, data in [
        ('{gsub(/aaa/,"bbb");print}', b'aaaaaa\naaaa\n\naa'),
        ('{gsub(/aba/,"bab");print}', b'abababa\nabaaba\n'),
        ('{gsub(/alpha/,"alpha");print}', b'alpha,alpha\n\nalpha'),
        ('{gsub(/abc/,"");print}', b'abcabca\nabc,abc'),
        ('{gsub(/abc/,"longer");print}', b'abcabc,ab\ncabc'),
        ('{gsub(/alpha/,"omega");print}', b''),
        ('{gsub(/alpha/,"omega");print}', b'alpha\r\nalpha\n\n'),
        ('{gsub(/東京/,"大阪");print}', '東京,京都\n東京東京'.encode()),
        (r'{gsub(/xx/,"\n,");print}', b'xx,xx\nxx,xx'),
        ('BEGIN {RS=":"; ORS=":"} {gsub(/ab/,":,");print}', b'a:b:ab::ab,ab'),
        ('BEGIN {RS=":"; ORS=":"} {gsub(/a:b/,"XYZ");print}', b'a:b:ab::ab,ab'),
        ('{gsub(/a.a/,"ABC");print}', b'aXa\naxbabaa'),
        ('{gsub(/ab/,"<&>");print}', b'abab\nab'),
    ]:
        compare(query + end, data)
    # A saved tail straddles the read buffer. A further record forces growth,
    # and the final unterminated match ends exactly at the logical limit.
    key = b'alpha'
    query = AWK_CASES['global substitution'] + end
    data = b'alpha\n' + b'x' * (262144 - 8) + key + b'\n' + key * 60000 + b'\n' + key
    (cwd / 'input').write_bytes(data)
    (cwd / 'empty').write_bytes(b'')
    compare(query, b'', 'input')
    compare(query, b'', 'input', 'input', 'empty')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='sawk-sub-') as tmp:
        work = Path(tmp)
        exe = work / 'sawk'
        for flags in [('--no-opt', '--features', 'leak-check'), ('--release', '--strip')]:
            subprocess.run([args.compiler.resolve(), 'build', ROOT / 'apps/sawk', '--no-cache',
                            '--human', '-o', exe, *flags], check=True, timeout=60)
            check(work, exe)
    print('sawk literal replacement, batch cases, buffer boundaries and END state passed')


if __name__ == '__main__':
    main()
