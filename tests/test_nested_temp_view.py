"""Regression test: a view of a fresh temporary must outlive the callee.

`consume(str_lit(make_hex()))` used to read freed storage: the owned
String temporary transferred into `str_lit` dropped at `str_lit` exit,
and the returned Str view was consumed afterwards. The fixture asserts
byte-exact contents for tail/non-tail, inout-first, parameter replacement,
deeply nested aggregates, effect arguments, tail resume and Bytes variants.
It also checks user drop counts and zero live allocations across backends
and opt modes.
"""

import argparse
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

from test_backends import run_wasm_wasi

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = (
    ROOT / 'tests' / 'fixtures' / 'nested_temp_view.swt',
    ROOT / 'tests' / 'fixtures' / 'nested_temp_view_wrappers.swt',
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    compiler = parser.parse_args().compiler.resolve()
    x86 = platform.machine() == 'x86_64'
    with tempfile.TemporaryDirectory(prefix='sweat-nested-temp-view-') as tmp:
        exe = Path(tmp) / 'nested_temp_view'
        builds = [('--no-opt', [], []), ('--release', [], [])]
        qemu = shutil.which('qemu-aarch64-static') or shutil.which('qemu-aarch64')
        if x86 and qemu:
            builds.append(('--release', ['--target', 'aarch64-linux'], [qemu]))
            builds.append(('--no-opt', ['--target', 'aarch64-linux'], [qemu]))
        for fixture in FIXTURES:
            for mode, target, runner in builds:
                subprocess.run([compiler, 'build', fixture, '--human', '--no-cache', mode, *target,
                                '-o', exe], check=True, timeout=120)
                subprocess.run([*runner, exe], check=True, timeout=10)
            for mode in ('--no-opt', '--release'):
                subprocess.run([compiler, 'build', fixture, '--human', '--no-cache', mode,
                                '--target', 'wasm32', '-o', exe], check=True, timeout=120)
                result = run_wasm_wasi(str(exe))
                assert result.returncode == 0, (fixture.name, mode, result.stderr)
    print('Nested temporary views survive the enclosing call (all backends) without leaks')


if __name__ == '__main__':
    main()
