"""Check native Arrow IPC streams and files, and optionally exchange batches with PyArrow."""

import argparse
import json
from pathlib import Path
import random
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''module test_ipc.main

use dataframe (DataFrame, Kind)
use dataframe.arrow (encode_stream, decode_stream, encode_file, decode_file, decode_columns)
use std.env (args)
use std.fs (atomic_write_bytes)
use std.io (BufReader, eprintln)
use std.proc (exit)
use std.rt (heap_alloc_count, heap_live_count)

fn check_bitmap_slice() fails String -> Unit {
  // Start partway through the column, crossing byte boundaries with both
  // null and false slots. Text offsets count bytes, including empty values.
  let schema: List[Kind] = List.from([Kind.boolean, Kind.text])
  let part = "true,🌍\nfalse,fives\n,\ntrue,\"\"\nfalse,xy\n"
  let frame = DataFrame.parse_csv("b,t\nfalse,skip\n" + part + part + part + part, schema)?
  for count in 0usize..18usize {
    let bytes = encode_stream(frame.slice(1usize, count))?
    let table = decode_stream(bytes)?
    assert table.len() == count
    for j in 0usize..count {
      let flag = table.boolean("b", j)?
      let text = table.text("t", j)?
      let slot = j % 5usize
      assert flag.is_none() == (slot == 2usize)
      assert flag.unwrap_or(false) == (slot == 0usize || slot == 3usize)
      assert text.is_none() == (slot == 2usize)
      if slot == 0usize { assert text.unwrap_or("") == "🌍" }
      if slot == 1usize { assert text.unwrap_or("") == "fives" }
      if slot == 3usize { assert text.unwrap_or("x") == "" }
    }
  }
}

// Repeated labels may share storage. Equal length and equal sampled bytes
// are insufficient for a match, and empty text must stay distinct from null.
fn check_repeated_text() fails String -> Unit {
  var part = "aX0bZ,1\naY0bZ,2\n,3\n\"\",4\n東京,5\n"
  for _ in 0..9 { part = part + part }
  let frame = DataFrame.parse_csv("t,n\n" + part, List.from([Kind.text, Kind.integer]))?
  let bytes = encode_stream(frame)?
  let before = heap_alloc_count()
  let table = decode_stream(bytes)?
  assert heap_alloc_count() - before < 128
  for i in 0usize..table.len() {
    let cell = table.text("t", i)?
    let k = i % 5usize
    if k == 0usize { assert cell.unwrap_or("") == "aX0bZ" }
    if k == 1usize { assert cell.unwrap_or("") == "aY0bZ" }
    if k == 2usize { assert cell.is_none() }
    if k == 3usize { assert cell.unwrap_or("x") == "" }
    if k == 4usize { assert cell.unwrap_or("") == "東京" }
  }
}

fn check_projection(ref bytes: Bytes, file: Bool) fails String -> Unit {
  let names = List.from(["paid", "n"])
  let part = decode_columns(bytes, names)?
  assert part.names().join(",") == "paid,n" && part.len() == 3usize
  let n = part.integer("n", 0usize)?
  let m = part.integer("n", 2usize)?
  let gap = part.boolean("paid", 1usize)?
  assert n.unwrap_or(0) == Int.min && m.unwrap_or(0) == Int.max && gap.is_none()
  assert part.kind("x").is_err() && part.text("n", 0usize).is_err()
  let none: List[String] = List.empty()
  assert decode_columns(bytes, none).is_err()
  assert decode_columns(bytes, List.from(["n", "n"])).is_err()
  assert decode_columns(bytes, List.from(["n", "Paid"])).is_err()

  // Projection must reject the same truncations and invalid mutations as
  // full reads. Changes to padding or valid data may still be accepted.
  var prefix = Bytes.empty()
  for i in 0usize..bytes.len() {
    assert decode_columns(prefix, names).is_err()
    if file { assert decode_file(prefix).is_err() } else { assert decode_stream(prefix).is_err() }
    (inout prefix).push(bytes[i])
    var changed = bytes
    changed[i] = changed[i] ^ 255u8
    let bad = if file { decode_file(changed).is_err() } else { decode_stream(changed).is_err() }
    if bad { assert decode_columns(changed, names).is_err() }
  }
}

fn sample() fails String -> DataFrame {
  check_bitmap_slice()?
  check_repeated_text()?
  var schema: List[Kind] = List.empty()
  (inout schema).push(Kind.text)
  (inout schema).push(Kind.integer)
  (inout schema).push(Kind.real)
  (inout schema).push(Kind.boolean)
  let csv = "team,n,x,paid\n東京,-9223372036854775808,2.5,true\n,,-1.5,\n\"\",9223372036854775807,,false\nexcluded,0,0.0,false"
  let frame = DataFrame.parse_csv(csv, schema)?
  let rows = frame.filter_int("n", Int.min, Int.max)?
  let subset = encode_file(rows.slice(1usize, 1usize))?
  let restored = decode_file(subset)?
  let maximum = restored.integer("n", 0usize)?
  let unset = restored.real("x", 0usize)?
  assert restored.len() == 1usize && maximum.unwrap_or(0) == Int.max && unset.is_none()
  let chunk = encode_stream(frame.slice(1usize, 2usize))?
  let part = decode_stream(chunk)?
  let number = part.real("x", 0usize)?
  let blank = part.text("team", 1usize)?
  let missing_flag = part.boolean("paid", 0usize)?
  let next_flag = part.boolean("paid", 1usize)?
  assert part.len() == 2usize && number.unwrap_or(0.0) == -1.5 && blank.unwrap_or("x") == ""
  assert missing_flag.is_none() && !next_flag.unwrap_or(true)
  let filtered = encode_stream(rows)?
  let loaded = decode_stream(filtered)?
  let team = loaded.text("team", 1usize)?
  let paid = loaded.boolean("paid", 1usize)?
  assert loaded.len() == 3usize && team.unwrap_or("missing") == "" && !paid.unwrap_or(true)
  let empty = rows.filter_text("team", "absent")?
  let encoded = encode_stream(empty)?
  let decoded = decode_stream(encoded)?
  assert decoded.len() == 0usize && decoded.names().len() == 4usize
  let no_rows = decode_columns(encoded, List.from(["x", "team"]))?
  assert no_rows.len() == 0usize && no_rows.names().join(",") == "x,team"
  let data = DataFrame.parse_csv("team,n,x,paid\n東京,-9223372036854775808,2.5,true\n,,-1.5,\n\"\",9223372036854775807,,false", schema)?
  let before = heap_alloc_count()
  let bytes = encode_stream(data)?
  // One output buffer and the two lists describing its layout.
  assert heap_alloc_count() - before <= 3
  let table = decode_stream(bytes)?
  assert table.len() == 3usize
  let n = table.integer("n", 0usize)?
  let m = table.integer("n", 2usize)?
  let missing = table.integer("n", 1usize)?
  let label = table.text("team", 0usize)?
  let x = table.real("x", 1usize)?
  assert n.unwrap_or(0) == Int.min && m.unwrap_or(0) == Int.max && missing.is_none()
  assert label.unwrap_or("") == "東京" && x.unwrap_or(0.0) == -1.5
  check_projection(bytes, false)?
  let file = encode_file(table)?
  check_projection(file, true)?
  let from_file = decode_file(file)?
  assert from_file.len() == 3usize
  assert decode_file(bytes).is_err() && decode_stream(file).is_err()
  table
}

fn run() io fails String -> Unit {
  let argv = args()
  if argv.len() == 2usize {
    let table = sample()?
    let data = encode_stream(table)?
    atomic_write_bytes(argv[1usize], data) else { fail "write" }
    return
  }
  var reader = BufReader.open_regular(argv[2usize]) else { fail "open" }
  let bytes = (inout reader).read_bytes(134217729usize) else {
    (inout reader).close()
    fail "read"
  }
  (inout reader).close()
  var names: List[String] = List.empty()
  for i in 4usize..argv.len() { names.push(argv[i]) }
  let table = if !names.is_empty() { decode_columns(bytes, names)? }
    else if bytes.len() > 0usize && bytes[0usize] == 65u8 { decode_file(bytes)? }
    else { decode_stream(bytes)? }
  let data = if argv.len() > 3usize && argv[3usize] == "file" { encode_file(table)? } else { encode_stream(table)? }
  atomic_write_bytes(argv[1usize], data) else { fail "write" }
}

fn main() io {
  var failed = false
  match run() {
    .ok(_) {}
    .err(s) { eprintln(s); failed = true }
  }
  assert heap_live_count() == 0
  if failed { exit(1) }
}
'''


def rejected(exe, path, invalid, name, reason=b'Arrow'):
    broken = path / 'invalid'
    broken.write_bytes(invalid)
    out = path / 'unexpected'
    for extra in ([], ['stream', name]):
        proc = subprocess.run([exe, out, broken, *extra], capture_output=True, timeout=5)
        assert proc.returncode == 1 and reason in proc.stderr and not out.exists(), proc


def check_native(exe, path):
    stream = path / 'native.arrow'
    subprocess.run([exe, stream], check=True, timeout=30)
    data = stream.read_bytes()
    other = path / 'copy.arrow'
    subprocess.run([exe, other, stream], check=True, timeout=10)
    assert other.read_bytes() == data
    assert data[:4] == b'\xff' * 4 and data[-8:] == b'\xff' * 4 + bytes(4)
    # Locate the first batch and the buffer table in our explicit V5 layout.
    start = 8 + struct.unpack_from('<I', data, 4)[0]
    metadata = start + 8
    body = metadata + struct.unpack_from('<I', data, start + 4)[0]
    descriptors = metadata + 96 + 4 * 16
    assert struct.unpack_from('<I', data, descriptors - 4)[0] == 9
    offsets = [body + struct.unpack_from('<Q', data, descriptors + 16*i)[0] for i in range(9)]
    for pos, fmt, bad in [
        (4, 'I', 0xfffffffe), (8, 'I', 0xffffffff), (24, 'I', 0x80000000),
        (metadata + 32, 'Q', 2**63), (metadata + 64, 'Q', 2**63 - 1),
        (metadata + 88, 'Q', 1000), (descriptors, 'Q', 2**64 - 1),
        (descriptors + 16, 'Q', 0), (descriptors + 24, 'Q', 1),
        (offsets[0], 'B', 0xff), (offsets[1] + 4, 'I', 0xffffffff),
        (offsets[1] + 8, 'I', 0), (offsets[2], 'B', 0xff),
        (offsets[6], 'Q', 0x7ff8000000000000),
    ]:
        broken = bytearray(data)
        struct.pack_into('<' + fmt, broken, pos, bad)
        rejected(exe, path, broken, 'n')
    # A one-column projection still has to fit the source's four-column budget.
    large = bytearray(data)
    struct.pack_into('<Q', large, metadata + 64, (1 << 21) + 1)
    rejected(exe, path, large, 'n', b'Arrow cell limit exceeded')
    rejected(exe, path, data + b'junk', 'n')
    rejected(exe, path, data[:start] + data, 'n')
    # Duplicate a field name without changing FlatBuffer offsets.
    rejected(exe, path, data.replace(b'team', b'paid'), 'n')
    file = path / 'native-file.arrow'
    subprocess.run([exe, file, stream, 'file'], check=True, timeout=10)
    subprocess.run([exe, other, file], check=True, timeout=10)
    assert other.read_bytes() == data
    blob = file.read_bytes()
    assert blob[:6] == blob[-6:] == b'ARROW1'
    footer = len(blob) - 10 - struct.unpack_from('<I', blob, len(blob) - 10)[0]
    for pos in (-1, -10, footer + 40, footer + 48, footer + 56, blob.rindex(b'team')):
        broken = bytearray(blob)
        broken[pos] ^= 1
        rejected(exe, path, broken, 'n')
    return data


def check_external(pa, exe, path, native):
    table = pa.ipc.open_stream(native).read_all()
    table.validate(full=True)
    assert table.to_pydict() == {
        'team': ['東京', None, ''], 'n': [-2**63, None, 2**63-1],
        'x': [2.5, -1.5, None], 'paid': [True, None, False]}

    assert pa.ipc.open_file(path / 'native-file.arrow').read_all().equals(table)

    def encode(t, compression=None, file=False):
        buf = pa.BufferOutputStream()
        options = pa.ipc.IpcWriteOptions(compression=compression)
        make = pa.ipc.new_file if file else pa.ipc.new_stream
        with make(buf, t.schema, options=options) as writer:
            writer.write_table(t, max_chunksize=113)
        return buf.getvalue().to_pybytes()

    rng = random.Random(2026)
    n = 3000
    data = pa.table({
        'id': list(range(n)),
        'text': [rng.choice(['', '😺', 'a\0b', 'test\0value', 'αβ', 'x\ny', None]) for _ in range(n)],
        'int': [rng.choice([None, 2**63-1, -2**63, rng.randrange(-1000, 1000)]) for _ in range(n)],
        'double': [rng.choice([None, 1e-200, -1e150, rng.random()]) for _ in range(n)],
        'bool': [rng.choice([True, False, None]) for _ in range(n)],
        'more': ['a' * (i % 16) for i in range(n)],
    })
    for source in (data, data.slice(34, 500), data.slice(0, 0), table):
        original = path / 'external.arrow'
        out = path / 'result.arrow'
        for file, reader in [(False, pa.ipc.open_stream), (True, pa.ipc.open_file)]:
            original.write_bytes(encode(source, file=file))
            for names in ([], source.column_names[::-2]):
                fmt = 'file' if file else 'stream'
                subprocess.run([exe, out, original, fmt, *names], check=True, timeout=10)
                decoded = reader(out).read_all()
                decoded.validate(full=True)
                assert decoded.equals(source.select(names) if names else source)
    for bad in (pa.table({'a': pa.array([1], pa.int32())}), pa.table({'a': [0.0] * 113 + [float('inf')]}),
                pa.table({'a': ['x' * (1024 * 1024 + 1)]}),
                pa.table({'a': [[1]]}), pa.table({'a': [b'bytes']}),
                pa.table({'a': pa.array(['x', 'x']).dictionary_encode()})):
        both = bad.append_column('id', pa.array(range(len(bad))))
        for file in (False, True):
            rejected(exe, path, encode(both, file=file), 'id')
    if pa.Codec.is_available('zstd'):
        rejected(exe, path, encode(table, 'zstd'), 'n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    parser.add_argument('--require-pyarrow', action='store_true')
    args = parser.parse_args()
    try:
        import pyarrow as pa
    except ImportError:
        if args.require_pyarrow:
            raise
        pa = None
    with tempfile.TemporaryDirectory(prefix='sweat-ipc-') as tmp:
        work = Path(tmp)
        app = work / 'app'
        (app / 'src').mkdir(parents=True)
        (app / 'src/main.swt').write_text(PROGRAM)
        (app / 'sweat.json').write_text(json.dumps({
            'name': 'test_ipc',
            'dependencies': {'dataframe': {'path': str(ROOT / 'packages/dataframe')}},
            'lints': {'unsafe': 'forbid', 'unused_must_use': 'deny'}}))
        exe = work / 'ipc'
        for flags in [('--no-opt', '--features', 'leak-check'), ('--release',)]:
            subprocess.run([args.compiler.resolve(), 'build', app, '--no-cache', '--human',
                            '-o', exe, *flags], check=True, timeout=60)
            data = check_native(exe, work)
            if pa is not None:
                check_external(pa, exe, work, data)
    print('Arrow IPC round trips and malformed input checks passed')
    print(f'PyArrow {pa.__version__} interoperability passed' if pa else 'PyArrow unavailable, external checks skipped')


if __name__ == '__main__':
    main()
