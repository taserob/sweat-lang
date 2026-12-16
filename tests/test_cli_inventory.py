"""Check the native build and CLI contract for every roadmap entry."""
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def inventory():
    rows = (ROOT / 'apps/ROADMAP.md').read_text().splitlines()
    groups = {}
    for row in rows:
        if re.match(r'^\| \d+ ', row):
            fields = row.split('|')
            priority = int(fields[1])
            assert priority not in groups, priority
            groups[priority] = re.findall(r'\[(s[a-z0-9]+)\]\(\1/README\.md\)', fields[3])
    assert set(groups) == set(range(1, 15)), groups
    return [name for group in groups.values() for name in group]


def main():
    tools = inventory()
    assert len(tools) == len(set(tools)) == 32, tools
    if sys.argv[1:]:
        assert sorted(tools) == sorted(sys.argv[1:]), 'Makefile and roadmap differ'
    for name in tools:
        app = ROOT / 'apps' / name
        assert (app / 'README.md').is_file(), name
        config = json.loads((app / 'sweat.json').read_text())
        assert config['name'] == name and (app / config['src'] / 'main.swt').is_file(), name
        binary = ROOT / 'build' / name
        elf = subprocess.check_output(['readelf', '-Wl', binary], text=True)
        assert 'INTERP' not in elf and ' RWE ' not in elf, name
        assert any('GNU_STACK' in line and ' RW ' in line for line in elf.splitlines()), name
        for arg in ['--help', '--version']:
            p = subprocess.run([binary, arg], input=b'', capture_output=True, timeout=5)
            assert p.returncode == 0 and name.encode() in p.stdout, (name, arg, p)
    print(f'PASS {len(tools)} roadmap binaries, project names, static ELF permissions, help and version')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('requires Python assertions')
    main()
