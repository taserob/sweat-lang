"""Exercise signed SPIR-V publication, rejection and live Vulkan pipeline replacement."""

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "packages/shader-reload"
TRIANGLE = ROOT / "examples/vk-triangle"
SHADERS = ROOT / "tests/fixtures/shaders/vk-triangle"
VS = SHADERS / "triangle.vert.spv"
FS = SHADERS / "triangle.frag.spv"
PROBE = r'''module watcher_probe.main
use std.env (args)
use std.fs (atomic_write, atomic_write_bytes)
use std.rt (heap_alloc_count, heap_live_count)
use std.io (println)
use shader_reload (Watch, read_regular)

fn revisions(path: String, key: String, second: String, conflict: String, last: String, legacy: String) io {
  let initial = read_regular(path, 10000usize) else panic("initial")
  let newer = read_regular(second, 10000usize) else panic("second")
  let same_revision = read_regular(conflict, 10000usize) else panic("conflict")
  let high = read_regular(last, 10000usize) else panic("highest")
  let old = read_regular(legacy, 10000usize) else panic("legacy")
  assert Watch.open_versioned(path, key, 0u64).is_err()
  var watch = Watch.open_versioned(path, key, 8u64) else panic("watch")
  let first = watch.poll("") else panic("first")
  let a = first else panic("not loaded")
  assert a.revision() == 8u64
  assert watch.accept("").is_err()
  assert watch.accept("foreign").is_err()
  assert watch.accept(a.id()).is_ok()
  assert watch.accept(a.id()).is_err()
  let before = heap_alloc_count()
  for _ in 0usize..10000usize {
    let idle = watch.poll(a.id()) else panic("idle")
    assert idle.is_none()
  }
  assert before == heap_alloc_count()
  assert atomic_write_bytes(path, initial).is_ok()
  assert watch.poll(a.id()).is_err()
  assert atomic_write_bytes(path, old).is_ok()
  assert watch.poll(a.id()).is_err()
  // Simulate pipeline failure by discarding a verified candidate. A retry
  // must work and the failed high revision cannot poison the next update.
  for _ in 0usize..2usize {
    assert atomic_write_bytes(path, high).is_ok()
    let pending = watch.poll(a.id()) else panic("failed build retry")
    let offer = pending else panic("missing")
    assert offer.revision() == 0xffffffffffffffffu64
  }
  assert atomic_write_bytes(path, newer).is_ok()
  let candidate = watch.poll(a.id()) else panic("new")
  let b = candidate else panic("not loaded")
  assert b.revision() == 9u64 && watch.accept(b.id()).is_ok()
  assert atomic_write_bytes(path, same_revision).is_ok()
  assert watch.poll(b.id()).is_err()
  assert atomic_write_bytes(path, initial).is_ok()
  assert watch.poll(b.id()).is_err()
  var restarted = Watch.open_versioned(path, key, 9u64) else panic("restart")
  assert restarted.poll("").is_err()
  assert atomic_write_bytes(path, high).is_ok()
  let maximum = watch.poll(b.id()) else panic("highest")
  let top = maximum else panic("not loaded")
  assert watch.accept(top.id()).is_ok()
  assert atomic_write_bytes(path, high).is_ok()
  assert watch.poll(top.id()).is_err()
  assert atomic_write_bytes(path, newer).is_ok()
  assert watch.poll(top.id()).is_err()
  println("strict revisions passed")
}

fn main() io {
  let av = args()
  let path = av[1usize]
  if av.len() == 7usize {
    revisions(path, av[2usize], av[3usize], av[4usize], av[5usize], av[6usize])
    return
  }
  if av.len() == 4usize {
    var strict = Watch.open_versioned(path, av[2usize], 1u64) else panic("watch")
    assert strict.poll("").is_err()
    return
  }
  var watch = Watch.open(path, av[2usize]) else panic("watch")
  if av.len() == 3usize {
    assert watch.poll("").is_err()
    return
  }
  let first = watch.poll("") else panic("initial read")
  let pair = first else panic("missing")
  let id = pair.id()
  assert pair.vertex_code().len() > 0usize && pair.fragment_code().len() > 0usize
  let before = heap_alloc_count()
  for _ in 0usize..10000usize {
    let p = watch.poll(id) else panic("idle")
    assert p.is_none()
  }
  let delta = heap_alloc_count() - before
  println("idle allocations={delta}")
  assert delta == 0u64
  let original = read_regular(path, 10000usize) else panic("read")
  let replacement = read_regular(av[3usize], 10000usize) else panic("read second")
  assert atomic_write(av[4usize], "ignored").is_ok()
  let noise = heap_alloc_count()
  let ignored = watch.poll(id) else panic("unrelated")
  assert ignored.is_none() && heap_alloc_count() == noise
  assert atomic_write_bytes(path, original).is_ok()
  let duplicate = watch.poll(id) else panic("duplicate")
  assert duplicate.is_none()
  let live = heap_live_count()
  for _ in 0usize..10usize {
    assert atomic_write(path, "short").is_ok()
    assert watch.poll(id).is_err()
    let idle = watch.poll(id) else panic("error loop")
    assert idle.is_none()
    assert atomic_write_bytes(path, replacement).is_ok()
    let ok = watch.poll(id) else panic("recovery")
    let next = ok else panic("no recovery")
    assert next.id() != id && String.from_bytes(next.vertex_code()) == String.from_bytes(pair.vertex_code())
  }
  println("live delta={heap_live_count() - live}")
  assert heap_live_count() == live
}
'''


def run(*argv, reject=False):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=20)
    assert p.returncode == int(reject), (argv, p.returncode, p.stdout, p.stderr)
    return p.stderr if reject else p.stdout


def publish(dest, data):
    src = dest.with_suffix(".tmp")
    src.write_bytes(data)
    src.replace(dest)


def window(exe, path, key, first, second, third):
    publish(path, first)
    with subprocess.Popen([exe, "--frames", "90", "--gpu-timing", "--validate",
                           "--watch-shaders", path, key, "--min-revision", "8"], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True) as p:
        timeout = threading.Timer(30, p.kill)
        timeout.start()
        lines = []
        try:
            for line in p.stdout:
                lines.append(line)
                if "shader reload applied " + first[-64:-56].hex() in line:
                    publish(path, first[:20] + b"\xff" * 8 + first[28:])
                elif "shader reload rejected: untrusted shader signature" in line:
                    publish(path, second)
                elif "shader reload applied " + second[-64:-56].hex() in line:
                    publish(path, second)
                elif "shader replay or rollback: revision 9, active 9" in line:
                    publish(path, first)
                elif "shader replay or rollback: revision 8, active 9" in line:
                    publish(path, third)
            output = "".join(lines)
            assert p.wait() == 0, output
        finally:
            timeout.cancel()
    assert output.count("shader reload applied") == 3, output
    assert output.count("shader reload rejected") == 3, output
    assert "shader reload applied " + second[-64:-56].hex() in output, output
    assert "shader reload applied " + third[-64:-56].hex() + " revision=10" in output, output
    assert "presented 90 frames " in output and "validation errors=0" in output, output
    assert "sweat_draw_allocations=0" in output, output
    if "GPU timing:" in output:
        assert "submissions=90 " in output, output
    print(output.strip())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    cc = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-shader-") as name:
        root = Path(name)
        (root / "src").mkdir()
        (root / "src/main.swt").write_text(PROBE)
        (root / "sweat.json").write_text(json.dumps({
            "name": "watcher_probe", "src": "src", "dependencies": {"shader_reload": {"path": str(PKG)}}
        }))
        probe, tool, seed = root / "probe", root / "tool", root / "seed"
        bundle, other, frag = root / "bundle", root / "other", root / "frag"
        flags = ["--forbid-unsafe", "--no-cache", "--human"]
        print(run(cc, "test", PKG, "--human").strip())
        run(cc, "build", PKG / "pack", *flags, "--release", "-o", tool)
        pqc_key_file = root / "pqc_key"
        pqc_pub = run(tool, "keygen", pqc_key_file).strip()
        assert (
            len(bytes.fromhex(pqc_pub)) == 2592
            and pqc_key_file.stat().st_size == 4896
            and pqc_key_file.stat().st_mode & 0o777 == 0o600
        )
        pqc_secret = pqc_key_file.read_bytes()
        run(tool, "keygen", pqc_key_file, reject=True)
        assert pqc_key_file.read_bytes() == pqc_secret

        key = run(tool, "keygen", "--legacy-ed25519", seed).strip()
        assert len(bytes.fromhex(key)) == 32 and seed.stat().st_mode & 0o777 == 0o600
        secret = seed.read_bytes()
        run(tool, "keygen", "--legacy-ed25519", seed, reject=True)
        assert seed.read_bytes() == secret
        if not Path("/usr/bin/spirv-val").exists():
            run(tool, "sign", seed, VS, FS, bundle, reject=True)
            print("missing /usr/bin/spirv-val, verified fail-closed behavior, skipping signed fixtures")
            return
        run(tool, "sign", seed, VS, FS, bundle)
        first = bundle.read_bytes()
        seed.chmod(0o640)
        run(tool, "sign", seed, VS, FS, bundle, reject=True)
        seed.chmod(0o600)
        run(tool, "sign", seed, FS, VS, bundle, reject=True)
        # A valid location change would break the cross-stage interface.
        source = FS.read_bytes()
        frag.write_bytes(source.replace(struct.pack("<II", 30, 0), struct.pack("<II", 30, 1)))
        run("/usr/bin/spirv-val", "--target-env", "vulkan1.3", frag)
        assert "location zero" in run(tool, "sign", seed, VS, frag, bundle, reject=True)
        # A bad OpReturn fails semantic validation even with good framing and stage.
        frag.write_bytes(source.replace(struct.pack("<I", 0x100FD), struct.pack("<I", 0x10000)))
        assert "validation failed" in run(tool, "sign", seed, VS, frag, bundle, reject=True)
        assert bundle.read_bytes() == first
        # A distinct valid shader with 0.75 alpha.
        frag.write_bytes(source.replace(struct.pack("<f", 1.0), struct.pack("<f", 0.75)))
        run(tool, "sign", seed, VS, frag, other)
        second = other.read_bytes()
        assert first != second
        wrong = run(tool, "keygen", "--legacy-ed25519", root / "wrong").strip()
        # Verify default ML-DSA-87 SWEAT-SHADERS-3\0 bundle format as well.
        pqc_bundle = root / "pqc_bundle"
        run(tool, "sign", pqc_key_file, VS, FS, pqc_bundle, "--revision", "8")
        assert pqc_bundle.read_bytes()[:16] == b"SWEAT-SHADERS-3\0"
        assert struct.unpack_from("<Q", pqc_bundle.read_bytes(), 20)[0] == 8
        v8, v9, conflict, high, v10 = [root / name for name in ("v8", "v9", "same", "high", "v10")]
        for dest, shader, revision in [(v8, FS, 8), (v9, frag, 9), (conflict, FS, 9),
                                       (high, FS, 2**64 - 1), (v10, FS, 10)]:
            run(tool, "sign", seed, VS, shader, dest, "--revision", str(revision))
            assert dest.read_bytes()[:16] == b"SWEAT-SHADERS-2\0"
            assert struct.unpack_from("<Q", dest.read_bytes(), 20)[0] == revision
        invalid = ["", "0", "01", "-1", "+2", "1 ", str(2**64), "9"*21]
        for value in invalid:
            run(tool, "sign", seed, VS, FS, bundle, "--revision", value, reject=True)
        assert bundle.read_bytes() == first
        valid = v8.read_bytes()
        strict = root / "strict"
        tampered = [first, valid[:20] + bytes(8) + valid[28:],
                    valid[:20] + struct.pack("<Q", 9) + valid[28:],
                    valid[:20] + b"\xff"*8 + valid[28:],
                    valid[:-64] + first[-64:], valid[:-1], bytes(524381)]

        for opt in ["--no-opt", "--release"]:
            run(cc, "build", root, *flags, opt, "-o", probe)
            publish(bundle, first)
            publish(strict, valid)
            print(opt, run(probe, strict, key, v9, conflict, high, bundle).strip())
            run(probe, v8, key)
            for bad in tampered:
                publish(strict, bad)
                run(probe, strict, key, "reject")
            run(probe, bundle, wrong)
            print(opt, run(probe, bundle, key, other, root / "noise").strip())
            for bad in [b"", first[:-1], first[:-64] + second[-64:], b"?" + first[1:],
                        first[:16] + b"\xff"*4 + first[20:], bytes(524373)]:
                publish(bundle, bad)
                run(probe, bundle, key)
            link = root / ("link" + opt)
            link.symlink_to(other)
            run(probe, link, key)
            fifo = root / ("fifo" + opt)
            os.mkfifo(fifo)
            run(probe, fifo, key)
        if os.uname().machine == "x86_64":
            exe = root / "tri"
            run(cc, "build", TRIANGLE, *flags, "--release", "--link-c", "-o", exe)
            run(exe, "--watch-shaders", bundle, reject=True)
            run(exe, "--min-revision", "8", reject=True)
            for value in invalid:
                run(exe, "--watch-shaders", bundle, key, "--min-revision", value, reject=True)
            if os.environ.get("SWEAT_VK_WINDOW") == "1":
                window(exe, bundle, key, valid, v9.read_bytes(), v10.read_bytes())


if __name__ == "__main__":
    main()
