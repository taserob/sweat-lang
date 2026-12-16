"""Exercise compiler profiling, execution trace, offline Studio and guided layout."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
SOURCE = '''module training.main

use std.io (println)
use std.env (args)
@inline(never)
fn rare(n: Int) -> Int { n * 2 }
@inline(never)
fn frequent(n: Int) -> Int { n + 1 }

fn main() io {
  let argv = args()
  let limit = argv[1usize].parse_int() else 0
  var result = rare(limit)
  for _i in 0..limit { result = frequent(result) }
  println("{result}")
}
'''


ACTIVITY = '''module lock.main
use std.thread (AtomicInt, SyncMutex, Thread)
use std.time (sleep_ms)
use std.rt (syscall, str_ptr, addr_of, load_u32, to_int)
fn main() io {
  let ready = AtomicInt.new(0)
  let m = SyncMutex.new(1)
  m.lock()
  let t = Thread.start(fn() -> Int {
    ready.store(1)
    m.lock()
    m.unlock()
    1
  })
  while ready.load() == 0 { sleep_ms(1u64) }
  sleep_ms(30u64)
  m.unlock()
  assert t.join() == 1
  unsafe {
    var fds = 0u64
    var buf = 0u64
    let p = addr_of(fds)
    assert syscall(22,p) == 0
    let r = to_int(load_u32(p,0usize))
    let w = to_int(load_u32(p,4usize))
    assert syscall(1,w,str_ptr("test"),4) == 4
    assert syscall(0,r,addr_of(buf),8) == 4
    assert syscall(1,-1,str_ptr("test"),4) < 0
    let _ = syscall(3,r)
    let _ = syscall(3,w)
    assert syscall(53,1,1,0,p) == 0
    let a = to_int(load_u32(p,0usize))
    let b = to_int(load_u32(p,4usize))
    assert syscall(44,a,str_ptr("seven!!"),7,0,0,0) == 7
    assert syscall(45,b,addr_of(buf),8,0,0,0) == 7
    let _ = syscall(3,a)
    let _ = syscall(3,b)
  }
}
'''

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    compiler = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix='sweat-profile-') as folder:
        wd = Path(folder)

        def run(*args, rc=0):
            p = subprocess.run(args, cwd=wd, capture_output=True, text=True, timeout=30)
            assert p.returncode == rc, (args, p.returncode, p.stderr, p.stdout[:1000])
            return p.stdout

        def sweat(*args, **kwargs):
            return run(compiler, *args, **kwargs)

        src = wd / 'a<&script>.swt'
        src.write_text(SOURCE)
        for flag in ('--target', '--workspace', '--emit-obj', '--coverage'):
            extra = ('aarch64-linux',) if flag == '--target' else ()
            sweat('profile', src, flag, *extra, rc=2)
        if platform.machine() != 'x86_64':
            print('Verified rejection on unsupported host')
            return

        profile = wd / 'train.pgo'
        assert sweat('profile', src, '--save-pgo', profile, '--', '40') == '120\n'
        report = json.loads((wd / 'profile.json').read_text())
        assert not report['events'] and not report['invalid'] and not report['dropped']
        assert report['writeBytes'] == len(b'120\n')
        greeting = sweat('trace', ROOT / 'examples/hello')
        assert json.loads((wd / 'trace.json').read_text())['writeBytes'] == len(greeting.encode()) > 0
        assert report['threads'] == 1 and report['elapsedNs'] > 0
        functions = {f['name']: f for f in report['functions']}
        assert functions['frequent']['calls'] == functions['frequent']['completed'] == 40
        assert functions['rare']['calls'] == 1
        assert sum(f['allocatedBytes'] for f in functions.values()) > 0
        assert sum(f['selfNs'] for f in functions.values()) == functions['main']['cpuNs']
        assert profile.stat().st_mode & 0o077 == 0
        baseline, guided = wd / 'baseline', wd / 'guided'
        sweat('build', src, '-o', baseline)
        sweat('build', src, '--pgo', profile, '--incremental', '-o', guided)
        for exe in (baseline, guided):
            assert assert_zero_libc_pie(exe)[0]
            assert run(exe, '103') == '309\n'
        symbols = run('nm', '-n', baseline)
        assert symbols.index('4rare_') < symbols.index('8frequent_')
        symbols = run('nm', '-n', guided)
        assert symbols.index('4rare_') > symbols.index('8frequent_')
        assert sweat('trace', src, '--', '40') == '120\n'
        trace = json.loads((wd / 'trace.json').read_text())
        assert len(trace['events']) == sum(f['calls']*2 + f['allocations'] for f in trace['functions'])
        assert trace['events'][0][0] == 0 and trace['events'][-1][0] == trace['elapsedNs']
        assert sweat('studio', src, '--', '40') == '120\n'
        html = (wd / 'studio.html').read_text()
        assert src.name not in html
        raw = re.search(r'id="profile">(.*?)</script>', html, re.S).group(1)
        assert json.loads(raw)['functions'][0]['file'] == str(src)
        script = re.search(r'<script>(.*?)</script>', html, re.S).group(1)
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        assert "script-src 'sha256-" + digest + "'" in html
        assert '<script src=' not in html
        # Counters must survive timeline saturation. Timings stay explicitly partial.
        assert sweat('profile', src, '--', '150000') == '450000\n'
        full = json.loads((wd / 'profile.json').read_text())
        hot = next(f for f in full['functions'] if f['name'] == 'frequent')
        assert full['dropped'] > 0 and hot['completed'] < hot['calls'] == 150000
        # Real concurrent workload with argument forwarding.
        data = wd / 'input'
        data.write_bytes(bytes(range(256)) * 4096)
        sweat('trace', ROOT / 'examples/adaptive-pipeline', '--', data, '2', '2')
        threads = json.loads((wd / 'trace.json').read_text())
        assert threads['threads'] >= 2 and not threads['invalid']
        assert all(f['calls'] == f['completed'] for f in threads['functions'])
        locks = wd / 'locks.swt'
        locks.write_text(ACTIVITY)
        sweat('trace', locks)
        activity = json.loads((wd / 'trace.json').read_text())
        assert not activity['invalid'] and activity['threads'] == 2
        assert activity['contendedLocks'] == len(activity['waits']) == 1
        start, duration, tid, owner = activity['waits'][0]
        assert 0 < start < start + duration <= activity['elapsedNs']
        assert activity['waitNs'] == activity['maxWaitNs'] == duration
        assert any(event[1] == tid for event in activity['events'])
        assert next(f for f in activity['functions'] if f['id'] == owner)['waitNs'] == duration
        for key, count in [('readBytes', 4), ('writeBytes', 4), ('sentBytes', 7), ('receivedBytes', 7)]:
            assert activity[key] == sum(f[key] for f in activity['functions']) == count
        sweat('profile', locks, '-o', 'conflict', '--save-pgo', './conflict', rc=2)
        assert not (wd / 'conflict').exists()
        # Failed programs still have a report and never train a build.
        bad = wd / 'bad.swt'
        bad.write_text('module bad\nfn main() { assert false }\n')
        sweat('profile', bad, '--save-pgo', 'bad.pgo', rc=101)
        assert json.loads((wd / 'profile.json').read_text())['exitCode'] == 101
        assert not (wd / 'bad.pgo').exists()
        link = wd / 'link'
        link.symlink_to(src)
        sweat('profile', src, '-o', link, rc=2)
        sweat('trace', src, '-o', src, rc=2)
        assert src.read_text() == SOURCE
        orig = profile.read_bytes()
        sweat('build', src, '--pgo', profile, '-o', './train.pgo', rc=2)
        alias = wd / 'alias'
        alias.hardlink_to(profile)
        sweat('build', src, '--pgo', profile, '-o', alias, rc=2)
        assert alias.read_bytes() == profile.read_bytes() == orig
        for damaged in (orig[:-1], orig + b'!', orig[:17] + bytes([orig[17] ^ 1]) + orig[18:]):
            profile.write_bytes(damaged)
            sweat('build', src, '--pgo', profile, '-o', guided, rc=2)
        profile.write_bytes(orig)
        src.write_text(SOURCE.replace('n + 1', 'n + 2'))
        sweat('build', src, '--pgo', profile, '-o', guided, rc=2)
        assert run(guided, '103') == '309\n'
        print('Profile, trace, Studio, training, layout, overflow and rejection checks passed')


if __name__ == '__main__':
    main()
