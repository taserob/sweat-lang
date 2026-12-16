"""Native Parquet round trips, corrupt input checks and optional PyArrow exchange."""

import argparse
import json
from pathlib import Path
import random
import statistics
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''module check_parquet.main

use dataframe (DataFrame, Kind)
use dataframe.parquet (encode_file, decode_file)
use std.env (args)
use std.fs (atomic_write_bytes)
use std.io (BufReader, println, eprintln)
use std.proc (exit)
use std.rt (heap_live_count)
use std.time (monotonic_ns)

fn sample() fails String -> DataFrame {
  var schema: List[Kind] = List.empty()
  (inout schema).push(Kind.text)
  (inout schema).push(Kind.integer)
  (inout schema).push(Kind.real)
  (inout schema).push(Kind.boolean)
  let csv = "team,n,x,paid\n東京,-9223372036854775808,2.5,true\n,,-1.5,\n\"\",9223372036854775807,,false"
  let frame = DataFrame.parse_csv(csv, schema)?
  let bytes = encode_file(frame)?
  let table = decode_file(bytes)?
  assert table.len() == 3usize && table.names().join(",") == "team,n,x,paid"
  let n = table.integer("n", 0usize)?
  let m = table.integer("n", 2usize)?
  let missing = table.integer("n", 1usize)?
  let label = table.text("team", 0usize)?
  let x = table.real("x", 1usize)?
  let empty = table.text("team", 2usize)?
  let missing_flag = table.boolean("paid", 1usize)?
  let paid = table.boolean("paid", 2usize)?
  assert n.unwrap_or(0) == Int.min && m.unwrap_or(0) == Int.max && missing.is_none()
  assert label.unwrap_or("") == "東京" && x.unwrap_or(0.0) == -1.5
  assert empty.unwrap_or("missing") == "" && missing_flag.is_none() && !paid.unwrap_or(true)
  let selected = frame.filter_bool("paid", false)?
  let output = encode_file(selected)?
  let single = decode_file(output)?
  let value = single.integer("n", 0usize)?
  assert single.len() == 1usize && value.unwrap_or(0) == Int.max
  let absent = frame.filter_text("team", "absent")?
  let encoded = encode_file(absent)?
  let decoded = decode_file(encoded)?
  assert decoded.len() == 0usize && decoded.names().len() == 4usize
  var prefix = Bytes.empty()
  for i in 0usize..bytes.len() {
    assert decode_file(prefix).is_err()
    (inout prefix).push(bytes[i])
    var mutated = bytes
    mutated[i] = mutated[i] ^ 255u8
    let _ = decode_file(mutated)
  }
  table
}

fn benchmark(path: String) io fails String -> Unit {
  var schema: List[Kind] = List.empty()
  (inout schema).push(Kind.text)
  (inout schema).push(Kind.integer)
  (inout schema).push(Kind.boolean)
  let frame = DataFrame.read_csv(path, schema)?
  let start = monotonic_ns()
  let data = encode_file(frame)?
  let middle = monotonic_ns()
  let decoded = decode_file(data)?
  let finish = monotonic_ns()
  assert decoded.len() == frame.len()
  let totals = decoded.group_all().sum_int("net")?
  assert totals[0usize].unwrap_or(0) == 15625000
  println("{data.len()} {middle - start} {finish - middle}")
}

fn run() io fails String -> Unit {
  let argv = args()
  if argv.len() == 2usize {
    let table = sample()?
    let data = encode_file(table)?
    atomic_write_bytes(argv[1usize], data) else { fail "write" }
    var schema: List[Kind] = List.empty()
    schema.push(Kind.text)
    let empty = DataFrame.parse_csv("a\n\n\n\n", schema)?
    let nulls = encode_file(empty)?
    atomic_write_bytes(argv[1usize] + ".null", nulls) else { fail "write" }
    return
  }
  if argv[1usize] == "bench" { benchmark(argv[2usize])?; return }
  var reader = BufReader.open_regular(argv[2usize]) else { fail "open" }
  let bytes = (inout reader).read_bytes(134217729usize) else {
    (inout reader).close()
    fail "read"
  }
  (inout reader).close()
  let table = decode_file(bytes)?
  let data = encode_file(table)?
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


def reject(exe, work, data):
    src, dst = work / 'invalid.parquet', work / 'unexpected'
    src.write_bytes(data)
    result = subprocess.run([exe, dst, src], capture_output=True, timeout=5)
    assert result.returncode == 1 and b'Parquet' in result.stderr and not dst.exists(), result


def check_native(exe, work):
    path, other = work / 'sample.parquet', work / 'copy.parquet'
    subprocess.run([exe, path], check=True, timeout=15)
    subprocess.run([exe, other, path], check=True, timeout=5)
    data = path.read_bytes()
    assert data == other.read_bytes()
    assert data[:4] == data[-4:] == b'PAR1'
    footer = len(data) - 8 - struct.unpack_from('<I', data, len(data) - 8)[0]
    assert data[footer:footer+2] == b'\x15\x02'
    # Change the first chunk's advertised PLAIN encoding to RLE_DICTIONARY
    # without changing the actual PLAIN page. Both encoding IDs are valid.
    encodings = data.index(b'\x19\x25\x00\x06', footer)
    broken = bytearray(data)
    broken[encodings+2] = 16
    reject(exe, work, broken)
    # An all-null page has no indices. Declaring a dictionary encoding
    # cannot make it valid to omit the dictionary page.
    nulls = Path(str(path) + '.null')
    subprocess.run([exe, other, nulls], check=True, timeout=5)
    broken = bytearray(nulls.read_bytes())
    assert broken == other.read_bytes()
    encodings = broken.index(b'\x19\x25\x00\x06')
    broken[encodings+2] = 16
    page = broken.index(b'\x2c\x15\x06\x15\x00', 4, encodings)
    broken[page+4] = 16
    reject(exe, work, broken)
    for i in [0, -1, footer, footer+1, data.index('東京'.encode())]:
        broken = bytearray(data)
        broken[i] ^= 255
        reject(exe, work, broken)
    # Oversized header, footer and PLAIN string. The first page is an
    # optional string column with a bit-packed definition-level run.
    text = data.index('東京'.encode())
    for i in (5, len(data)-8, text-4, text-10):
        broken = bytearray(data)
        struct.pack_into('<I', broken, i, 0xffffffff)
        reject(exe, work, broken)
    reject(exe, work, data + b'junk')
    return path


def check_external(pa, pq, exe, work, native):
    sample = pq.read_table(native)
    sample.validate(full=True)
    assert sample.to_pydict() == {
        'team': ['東京', None, ''], 'n': [-2**63, None, 2**63-1],
        'x': [2.5, -1.5, None], 'paid': [True, None, False]}
    rng = random.Random(52813)
    n = 3000
    table = pa.table({
        'id': list(range(n)),
        'text': [rng.choice(['', '😺', 'test\0value', 'αβ', 'x\ny', None]) for _ in range(n)],
        'int': [rng.choice([None, 2**63-1, -2**63, rng.randrange(-1000, 1000)]) for _ in range(n)],
        'double': [rng.choice([None, 1e-200, -1e150, rng.random()]) for _ in range(n)],
        'bool': [rng.choice([True, False, None]) for _ in range(n)],
        'more': ['a' * (i % 16) for i in range(n)],
        'no_text': pa.nulls(n, pa.string()), 'no_bool': pa.nulls(n, pa.bool_()),
    })
    src, dst = work / 'external.parquet', work / 'transcoded.parquet'

    def exchange(source, **opts):
        pq.write_table(source, src, **opts)
        subprocess.run([exe, dst, src], check=True, timeout=15)
        result = pq.read_table(dst)
        result.validate(full=True)
        assert result.equals(source), opts

    for codec in ['NONE', 'SNAPPY', 'GZIP', 'ZSTD']:
        for version in ['1.0', '2.0']:
            for dictionary in [True, False]:
                exchange(table, compression=codec, data_page_version=version,
                         use_dictionary=dictionary, row_group_size=1255, data_page_size=512,
                         write_batch_size=128, write_page_checksum=True)
                broken = bytearray(src.read_bytes())
                column = pq.ParquetFile(src).metadata.row_group(0).column(0)
                start = column.dictionary_page_offset or column.data_page_offset
                broken[start + column.total_compressed_size - 1] ^= 1
                reject(exe, work, broken)
    # Corrupt a raw Snappy block without a page checksum. The final bytes
    # are a back-reference in this repetitive page.
    repeated = pa.table({'a': ['abc'] * 500})
    pq.write_table(repeated, src, compression='SNAPPY', use_dictionary=False)
    col = pq.ParquetFile(src).metadata.row_group(0).column(0)
    broken = bytearray(src.read_bytes())
    end = col.data_page_offset + col.total_compressed_size
    broken[end-2:end] = bytes(2)
    reject(exe, work, broken)
    exchange(table.slice(0, 0))
    exchange(table.slice(0, 0), use_dictionary=False)
    exchange(table, version='1.0', use_dictionary=True)
    exchange(pa.table({'x': list(range(70000)), 's': ['abc']*70000}), use_dictionary=False)
    exchange(pa.table({f'col{i}': [None, i] for i in range(20)}))
    for bad in [pa.table({'a': pa.array([1], pa.int32())}), pa.table({'a': [float('inf')]}),
                pa.table({'a': [[1]]}), pa.table({'a': [b'bytes']}),
                pa.table({'a': pa.array([1000], pa.timestamp('ms'))})]:
        pq.write_table(bad, src)
        reject(exe, work, src.read_bytes())


def benchmark(exe, work):
    csv = work / 'sample.csv'
    csv.write_text('region,net,paid\n' +
                   'North,120,true\nSouth,-10,true\nNorth,10,false\nSouth,5,true\n' * 125000)
    timings = []
    for _ in range(4):
        out = subprocess.check_output([exe, 'bench', csv], text=True, timeout=30)
        timings.append(list(map(int, out.split())))
    size, write_ns, read_ns = (statistics.median(x) for x in zip(*timings[1:]))
    print(f'500,000 rows, {size} bytes, median encode {write_ns / 1e6:.2f} ms, decode {read_ns / 1e6:.2f} ms')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    parser.add_argument('--require-pyarrow', action='store_true')
    parser.add_argument('--bench', action='store_true')
    args = parser.parse_args()
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError:
        if args.require_pyarrow:
            raise
        pa = None
    with tempfile.TemporaryDirectory(prefix='sweat-parquet-') as tmp:
        work = Path(tmp)
        app = work / 'app'
        (app / 'src').mkdir(parents=True)
        (app / 'src/main.swt').write_text(PROGRAM)
        (app / 'sweat.json').write_text(json.dumps({
            'name': 'check_parquet',
            'dependencies': {'dataframe': {'path': str(ROOT / 'packages/dataframe')}},
            'lints': {'unsafe': 'forbid', 'unused_must_use': 'deny'}}))
        exe = work / 'parquet'
        for flags in [('--no-opt', '--features', 'leak-check'), ('--release',)]:
            subprocess.run([args.compiler.resolve(), 'build', app, '--no-cache', '--human',
                            '-o', exe, *flags], check=True, timeout=60)
            path = check_native(exe, work)
            if pa is not None:
                check_external(pa, pq, exe, work, path)
        if args.bench:
            benchmark(exe, work)
    print('Parquet round trips and malformed input checks passed')
    print(f'PyArrow {pa.__version__} interoperability passed' if pa else 'PyArrow unavailable, external checks skipped')


if __name__ == '__main__':
    main()
