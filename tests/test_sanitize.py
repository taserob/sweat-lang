"""Check native test-only shadow allocator diagnostics and valid access paths."""
import argparse
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
HEADER = """use std.rt (
  heap_alloc, heap_free, buf_alloc, buf_free, heap_live_count, int_from_ptr, ptr_from_int,
  load_u8, load_u32, load_u64, store_u8, store_u32, store_u64, volatile_read_u32, volatile_write_u16,
  atomic_load_i64, atomic_store_i64, atomic_fetch_add_i64, atomic_cas_i64,
  copy_bytes, mem_find_byte, swap_rb, fill_alpha, fill_u32, put_u32, str_from_parts,
  aes256_ni_enc_block, ghash_clmul_block
)
"""
VALID = """
test "valid inputs" {
  unsafe {
    let before = heap_live_count()
    for n in 0..100 {
      let p = heap_alloc(43usize)
      store_u64(p, 35usize, 55u64)
      assert load_u64(p, 35usize) == 55u64
      let q = ptr_from_int(int_from_ptr(p) + 35usize)
      assert load_u8(q, 0usize) == 55u8
      assert load_u32(q, 4usize) == 0u32
      let b = buf_alloc(43usize)
      assert int_from_ptr(b.ptr) % 4096usize == 0usize
      copy_bytes(b.ptr, p, 43usize)
      assert mem_find_byte(b.ptr, 43usize, 55u8) == 35usize
      fill_u32(p, 1usize, 9usize, 17u32)
      put_u32(p, 9usize, 23u32)
      assert load_u32(p, 36usize) == 23u32
      swap_rb(b.ptr, p, 10usize)
      fill_alpha(b.ptr, 10usize, 0xFFFFFFFFu32)
      atomic_store_i64(p, n)
      assert atomic_fetch_add_i64(p, 1) == n
      assert atomic_cas_i64(p, n + 1, n)
      assert atomic_load_i64(p) == n
      volatile_write_u16(p, 3u16)
      assert volatile_read_u32(p) == 3u32
      buf_free(b)
      heap_free(p)
    }
    let empty = buf_alloc(0usize)
    copy_bytes(empty.ptr, empty.ptr, 0usize)
    buf_free(empty)
    assert heap_live_count() == before
  }
}
"""

# These operations used to read the allocation header through a raw pointer.
# Check both unique and shared list stores without relaxing the red zones.
COLLECTIONS = r'''
use std.http (parse_http_request)
use std.json (parse_unique_bounded)

test "map insert, detach and grow" {
  var m: Map[Int, Int] = Map.with_capacity(128usize)
  for i in 0..80 { m.set(i, i) }
  let keep = m
  m.set(80, 80)
  assert keep.len() == 80usize && keep.get(80).is_none()
  assert m.remove(0).is_some()
  m.set(81, 81)
  let before_io = m
  for i in 82..170 { m.set_io(i, i) }
  assert keep.get(0) == Option.some(0)
  assert before_io.get(82).is_none() && before_io.get(81) == Option.some(81)
  assert m.get(169) == Option.some(169)
}

test "byte appends within capacity" {
  var b = Bytes.empty()
  b.push_u64(1u64)
  let keep = b
  b.push_u64(2u64)
  assert keep.as_string() == "1" && b.as_string() == "12"
}

test "JSON key slots and HTTP header buckets" {
  var obj = "{"
  for i in 0..25 { obj = obj + "\"a" + String.from_int(i) + "\":12," }
  obj = obj + "\"last\":13}"
  assert parse_unique_bounded(obj, 1024usize).is_ok()
  let req = parse_http_request("GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: yes\r\n\r\n")
  assert req.headers.get("x-test").unwrap_or("") == "yes"
}
'''

# Each bad operation runs in a separate test child. Its diagnostic must point
# to the triggering line, even when the allocation succeeded in another frame.
OOB = [
    "let _ = load_u8(p, 7usize)",
    "let _ = load_u32(p, 4usize)",
    "let _ = load_u64(p, 0usize)",
    "store_u8(p, 7usize, 42u8)",
    "store_u32(p, 4usize, 42u32)",
    "store_u64(p, 0usize, 42u64)",
    "let _ = load_u8(p, 0xffffffffffffffffusize)",
    "let _ = load_u8(ptr_from_int(int_from_ptr(p) - 1usize), 0usize)",
    "let _ = load_u32(ptr_from_int(int_from_ptr(p) - 16usize), 0usize)",
    "let _ = load_u32(ptr_from_int(int_from_ptr(p) + 4usize), 0usize)",
    "let _ = load_u8(p, int_from_ptr(q) - int_from_ptr(p))",
    "store_u8(b.ptr, 45usize, 1u8)",
    "let _ = load_u8(heap_alloc(0usize), 0usize)",
    "let _ = load_u8(ptr_from_int(0usize), 0usize)",
    "copy_bytes(q, p, 8usize)",
    "copy_bytes(p, q, 8usize)",
    "let _ = mem_find_byte(p, 8usize, 0u8)",
    "swap_rb(q, p, 2usize)",
    "swap_rb(p, q, 2usize)",
    "fill_alpha(p, 2usize, 0u32)",
    "fill_alpha(p, 0x4000000000000000usize, 0u32)",
    "fill_u32(p, 1usize, 1usize, 0u32)",
    "put_u32(p, 1usize, 0u32)",
    "put_u32(p, 0x4000000000000000usize, 0u32)",
    "let _ = str_from_parts(p, 8usize)",
    "let _ = aes256_ni_enc_block(heap_alloc(239usize), q)",
    "let _ = aes256_ni_enc_block(heap_alloc(240usize), p)",
    "let _ = ghash_clmul_block(p, q)",
    "let _ = ghash_clmul_block(q, p)",
    "let _ = atomic_load_i64(p)",
    "atomic_store_i64(p, 1)",
    "let _ = atomic_fetch_add_i64(p, 1)",
    "let _ = atomic_cas_i64(p, 1, 2)",
    "volatile_write_u16(ptr_from_int(int_from_ptr(p) + 6usize), 42u16)",
    "let _ = volatile_read_u32(ptr_from_int(int_from_ptr(p) + 4usize))",
]
CASES = {
    "out of bounds": OOB,
    "invalid free": ["heap_free(ptr_from_int(4096usize))",
                     "heap_free(ptr_from_int(int_from_ptr(p) + 1usize))",
                     "heap_free(b.ptr)"],
    "double free": ["heap_free(p)\nheap_free(p)", "let a = b.ptr\nbuf_free(b)\nheap_free(a)"],
    "use after free": [
        "heap_free(p)\nlet _ = heap_alloc(7usize)\nlet _ = load_u8(p, 0usize)",
        "heap_free(q)\nstore_u64(q, 0usize, 3u64)",
        "let a = ptr_from_int(int_from_ptr(q) + 32usize)\nheap_free(q)\nlet _ = load_u8(a, 0usize)",
        "let a = b.ptr\nbuf_free(b)\nlet _ = load_u8(a, 0usize)",
        "heap_free(p)\ncopy_bytes(q, p, 4usize)",
    ],
}


def exercise(compiler, temp):
    def run(target, *args, code=0, cmd="test"):
        p = subprocess.run([compiler, cmd, target, "--sanitize", *args],
                           cwd=temp, capture_output=True, text=True, timeout=45)
        assert p.returncode == code, (cmd, target, args, p.returncode, p.stdout, p.stderr)
        return p

    source = HEADER + VALID
    expected = {}
    for reason, calls in CASES.items():
        for i, callspec in enumerate(calls):
            name = f"{reason} {i}"
            source += f'test "{name}" {{\n  unsafe {{\n'
            source += "    let p = heap_alloc(7usize)\n    let q = heap_alloc(65usize)\n    let b = buf_alloc(45usize)\n    assert int_from_ptr(p) != int_from_ptr(q) && int_from_ptr(b.ptr) > 0usize\n"
            for statement in callspec.splitlines():
                source += f"    {statement}\n"
            expected[name] = (reason, source.count("\n"))
            source += "  }\n}\n"
    fixture = temp / "memory.swt"
    fixture.write_text(source)
    p = run(fixture, "--json", code=1)
    assert p.stdout, p.stderr
    summary = json.loads(p.stdout)
    assert not summary["ok"] and summary["passed"] == 1 and summary["failed"] == len(expected), summary
    failures = {t["name"]: t for t in summary["tests"] if t["status"] == "fail"}
    assert failures.keys() == expected.keys(), (failures.keys() ^ expected.keys())
    for name, (reason, line) in expected.items():
        message = failures[name].get("sanitizer", "")
        assert message.startswith(f"sweat sanitizer: {reason} at "), (name, message)
        assert re.search(rf"memory\.swt:{line}:\d+$", message), (name, message, line)
    human = run(fixture, "--filter", "invalid free", "--human", code=1)
    assert human.stderr.count("sweat sanitizer: invalid free at ") == 3, human
    run(fixture, "--filter", "valid inputs", "--coverage", "--human")

    for arg in ("--race", "--stage0", "--fuzz", "--affected"):
        run(fixture, arg, code=2)
    run(fixture, cmd="build", code=2)

    collections = temp / "collections.swt"
    collections.write_text(COLLECTIONS)
    run(collections, "--human")

    stress = temp / "stress.swt"
    stress.write_text((ROOT / "tests/concurrency/stress.swt").read_text() + '\ntest "threads" { main() }\n')
    for _ in range(3):
        run(stress, "--human")

    for name, body in [("ok", VALID), ("bad", 'test "overflow" { unsafe { let _ = load_u8(heap_alloc(3usize), 3usize) } }\n')]:
        pkg = temp / name
        (pkg / "src").mkdir(parents=True)
        (pkg / "sweat.json").write_text(json.dumps({"name": name}))
        (pkg / "src/lib.swt").write_text(f"module {name}\n" + HEADER + body)
    (temp / "sweat.json").write_text(json.dumps({"workspace": {"members": ["ok", "bad"]}}))
    ws = json.loads(run(temp, "--workspace", "--json", code=1).stdout)
    assert ws["failed"] == ws["passed"] == 1, ws
    assert any(t.get("crate") == "bad" and "out of bounds" in t.get("sanitizer", "") for t in ws["tests"]), ws


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    if platform.machine() == "x86_64" and platform.system() == "Linux":
        with tempfile.TemporaryDirectory() as temp:
            exercise(parser.parse_args().compiler.resolve(), Path(temp))
        print("Native memory sanitizer checks passed")
    else:
        print("Skipping x86-64 Linux sanitizer checks on this host")
