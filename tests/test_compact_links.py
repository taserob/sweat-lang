"""SWT-056: checked compact links in the versioned SWB6 compiler cache.

The on-disk baseline is a 16-byte H128 checksum plus an SWB6 payload
(96B header, 32B/item, 12B/imp_use, 8B/edge, 32B/test). Imp-use owners and
edge endpoints are compact relative links -- u32 indices into the items
section. The loader must validate every target against its owner section
before exposing a view of the payload: any malformed length, wrong tag,
unknown flag, nonzero padding, duplicate key/record, self-edge, or link
outside the items section rejects the whole baseline (full recheck),
even when the checksum is recomputed to be valid. See docs/COMPACT_LINKS.md.
"""
import argparse
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import tempfile
from time import perf_counter

MASK = (1 << 64) - 1
K1, K2, K3 = 0x9E3779B97F4A7C15, 0xBF58476D1CE4E5B9, 0x94D049BB133111EB


def _mul(a, b):
    return (a * b) & MASK


class H128:
    def __init__(self, seed):
        self.a = 0xCBF29CE484222325 ^ seed
        self.b = 0x00000100000001B3 ^ _mul(seed, K1)

    def mix(self, v):
        self.a = _mul(self.a ^ _mul(v ^ K1, K2), K3)
        self.a ^= self.a >> 31
        self.b = _mul(self.b ^ _mul((v + self.a) & MASK, K1), K2)
        self.b ^= self.b >> 29

    def bytes(self, data):
        self.mix(len(data))
        i = 0
        while i + 8 <= len(data):
            self.mix(struct.unpack_from("<Q", data, i)[0])
            i += 8
        if i < len(data):
            tail = 0
            for j, byte in enumerate(data[i:]):
                tail |= byte << (8 * j)
            self.mix(tail)

    def finish(self):
        a1 = self.a ^ (self.a >> 30)
        a2 = _mul(a1 ^ self.b, K2)
        a3 = a2 ^ (a2 >> 27)
        a4 = _mul(a3, K3)
        fa = a4 ^ (a4 >> 31)
        b1 = self.b ^ (self.b >> 30)
        b2 = _mul(b1 ^ fa, K3)
        b3 = b2 ^ (b2 >> 27)
        b4 = _mul(b3, K2)
        fb = b4 ^ (b4 >> 31)
        return fa, fb


def checksum(payload):
    h = H128(0x53574235)
    h.bytes(bytes(payload))
    return struct.pack("<QQ", *h.finish())


def reseal(data):
    """Replace the 16-byte checksum with a valid one for this payload."""
    return checksum(data[16:]) + bytes(data[16:])


def counts(payload):
    return struct.unpack_from("<IIII", payload, 60)  # items, imp, edges, tests


def run(compiler, cwd, *args, success=True):
    proc = subprocess.run([compiler, *args], cwd=cwd, capture_output=True, text=True,
                          timeout=60, env={**os.environ, "SWEAT_CACHE_TRACE": "1"})
    assert (proc.returncode == 0) == success, (args, proc.returncode, proc.stderr, proc.stdout)
    return proc


def affected(compiler, cwd, target, *extra):
    proc = run(compiler, cwd, "test", target, "--affected", "--json", *extra)
    summary = json.loads(proc.stdout)
    assert summary["ok"] and "unchanged" in summary, summary
    return summary, proc.stderr


def expect_rejected(compiler, root, program, cache, names, *extra):
    summary, err = affected(compiler, root, program, *extra)
    assert sorted(t["name"] for t in summary["tests"]) == sorted(names), summary
    assert summary["unchanged"] == 0, summary
    for name in names:
        assert f'affected selected "{name}" reason=fallback-corrupt-baseline' in err, err
    # Full recheck rewrites a valid baseline; the next run hits it.
    summary, err = affected(compiler, root, program, *extra)
    assert summary["tests"] == [] and summary["unchanged"] == len(names), summary
    assert "cache hit affected" in err, err


def mutate_each(compiler, root, program, names, pristine_path, cache_subdir, mutations, *extra):
    pristine = pristine_path.read_bytes()
    # Self-check: our H128 replica matches the writer's checksum.
    assert reseal(pristine) == pristine, "python H128 replica diverges from compiler"
    for label, mutate in mutations:
        payload = bytearray(pristine[16:])
        mutate(payload)
        blob = reseal(bytes(16) + bytes(payload))
        assert blob == reseal(blob)  # sanity: checksum really is valid now
        pristine_path.write_bytes(blob)
        expect_rejected(compiler, root, program, cache_subdir, names, *extra)
        print(f"  rejected {label}")


MAIN_SRC = """fn base() -> Int { 1 }
fn wrapper() -> Int { base() + 2 }
fn other() -> Int { 42 }
test "direct" { assert base() > 0 }
test "transitive" { assert wrapper() > 0 }
test "unrelated" { assert other() == 42 }
"""
MAIN_NAMES = ["direct", "transitive", "unrelated"]

IMP_SRC = """use std.strings (split as parts)
fn helper() -> Bool {
  var sp = parts("a,b", ",")
  sp.next().is_some()
}
test "uses" { assert helper() }
test "other" { assert true }
"""


def edge_off(payload):
    n_items, n_imp, _, _ = counts(payload)
    return 96 + n_items * 32 + n_imp * 12


def put_edge(payload, idx, field, value):
    struct.pack_into("<I", payload, edge_off(payload) + idx * 8 + field * 4, value)


def main_mutations():
    return [
        ("edge link past items section", lambda p: put_edge(p, 0, 1, counts(p)[0])),
        ("edge link far out of range", lambda p: put_edge(p, 0, 0, 0xFFFFFFFE)),
        ("edge self-loop", lambda p: put_edge(p, 0, 1, struct.unpack_from("<I", p, edge_off(p))[0])),
        ("duplicate edge record", lambda p: p.__setitem__(slice(edge_off(p) + 8, edge_off(p) + 16),
                                                          bytes(p[edge_off(p):edge_off(p) + 8]))),
        ("wrong magic tag", lambda p: p.__setitem__(3, ord("5"))),
        ("nonzero reserved/version word", lambda p: struct.pack_into("<I", p, 4, 1)),
        ("unknown flag bit", lambda p: struct.pack_into("<I", p, 56, struct.unpack_from("<I", p, 56)[0] | 16)),
        ("nonzero header padding", lambda p: p.__setitem__(80, 1)),
        ("duplicate item key", lambda p: p.__setitem__(slice(96 + 32, 96 + 48), bytes(p[96:112]))),
        ("duplicate test key", lambda p: _dup_test_key(p)),
        ("trailing byte", lambda p: p.append(0)),
        ("truncated last record", lambda p: p.pop()),
    ]


def _dup_test_key(p):
    n_items, n_imp, n_edges, _ = counts(p)
    tests = 96 + n_items * 32 + n_imp * 12 + n_edges * 8
    p[tests + 32:tests + 48] = bytes(p[tests:tests + 16])


def imp_mutations():
    def owner_oob(p):
        n_items = counts(p)[0]
        struct.pack_into("<I", p, 96 + n_items * 32, n_items)  # link into imp section itself

    def dup_imp(p):
        n_items, n_imp, _, _ = counts(p)
        imp = 96 + n_items * 32
        rec = bytes(p[imp:imp + 12])
        p[imp + n_imp * 12:imp + n_imp * 12] = rec  # insert duplicate triple before edges
        struct.pack_into("<I", p, 64, n_imp + 1)

    return [("imp owner past items section", owner_oob),
            ("duplicate imp-use triple", dup_imp)]


def links(compiler, root):
    program = root / "main.swt"
    program.write_text(MAIN_SRC)
    cache_dir = ("--cache-dir", "maincache")
    summary, _ = affected(compiler, root, program, *cache_dir)
    assert summary["unchanged"] == 0 and len(summary["tests"]) == 3, summary
    summary, _ = affected(compiler, root, program, *cache_dir)
    assert summary["unchanged"] == 3, summary  # pristine baseline hits (compat)
    cache, = (root / "maincache" / "affected").iterdir()
    mutate_each(compiler, root, program, MAIN_NAMES, cache, "maincache", main_mutations(), *cache_dir)

    imp_program = root / "imp.swt"
    imp_program.write_text(IMP_SRC)
    imp_cache_dir = ("--cache-dir", "impcache")
    affected(compiler, root, imp_program, *imp_cache_dir)
    summary, _ = affected(compiler, root, imp_program, *imp_cache_dir)
    assert summary["unchanged"] == 2, summary
    icache, = (root / "impcache" / "affected").iterdir()
    mutate_each(compiler, root, imp_program, ["uses", "other"], icache, "impcache",
                imp_mutations(), *imp_cache_dir)

    # Cross-image: a structurally valid baseline from another program/item
    # set must not be applied here (identity hashes mismatch -> full select).
    cache.write_bytes((root / "impcache" / "affected" / icache.name).read_bytes()
                      if (root / "impcache" / "affected" / icache.name).exists()
                      else icache.read_bytes())
    summary, _ = affected(compiler, root, program, *cache_dir)
    assert summary["unchanged"] == 0 and len(summary["tests"]) == 3, summary
    summary, _ = affected(compiler, root, program, *cache_dir)
    assert summary["unchanged"] == 3, summary
    print("  rejected cross-image baseline")


def benchmark(compiler, root):
    count = 200
    source = root / "many.swt"
    body = "".join(f'fn value{i}() -> Int {{ {i} }}\n'
                   f'test "case{i}" {{ assert value{i}() >= 0 }}\n' for i in range(count))
    source.write_text(body)
    affected(compiler, root, source)
    cache, = (root / ".sweat" / "cache" / "affected").iterdir()
    pristine = cache.read_bytes()
    n_items, n_imp, n_edges, n_tests = counts(pristine[16:])
    run(compiler, root, "check", source, "--incremental", "--cache-dir", "inc")

    def median_ms(fn, reps=4):
        fn()  # warm-up
        samples = []
        for _ in range(reps):
            start = perf_counter()
            fn()
            samples.append(1000 * (perf_counter() - start))
        return sorted(samples)[len(samples) // 2]

    def cold_check():
        run(compiler, root, "check", source)

    def warm_check():
        proc = run(compiler, root, "check", source, "--incremental", "--cache-dir", "inc")
        assert "cache hit check" in proc.stderr, proc.stderr

    def affected_hit():
        summary, err = affected(compiler, root, source)
        assert summary["unchanged"] == count, summary

    times = {"check cold": median_ms(cold_check),
             "check incremental hit": median_ms(warm_check),
             "test --affected hit": median_ms(affected_hit)}

    payload = bytearray(pristine[16:])
    put_edge(payload, 0, 1, n_items)  # valid checksum, invalid compact link

    def affected_corrupt():
        cache.write_bytes(reseal(bytes(16) + bytes(payload)))
        summary, _ = affected(compiler, root, source)
        assert summary["unchanged"] == 0, summary

    times["test --affected corrupt-checksum-valid"] = median_ms(affected_corrupt)
    rss_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print("SWT-056 benchmark (median ms, includes process startup):")
    for label, ms in times.items():
        print(f"  {label:38} {ms:9.2f}")
    print(f"  cache bytes {len(pristine)} = 16 + 96 header + {n_items} items x32 "
          f"+ {n_imp} imp x12 + {n_edges} edges x8 + {n_tests} tests x32")
    print(f"  bytes/item {len(pristine) / max(n_items, 1):.1f}, peak child RSS so far {rss_kb} KiB")
    affected(compiler, root, source)  # leave a valid baseline behind
    summary, _ = affected(compiler, root, source)
    assert summary["unchanged"] == count, summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    parser.add_argument("--benchmark", action="store_true", help="measure startup/verification cost on 200 items")
    args = parser.parse_args()
    exe = args.compiler.resolve()
    with tempfile.TemporaryDirectory() as temp:
        links(exe, Path(temp))
        if args.benchmark:
            benchmark(exe, Path(temp))
    print("Compact-link tests passed")
