# shex

A fast, zero-libc streaming hex/ASCII inspector and binary reconstructor
(`xxd`/`hexdump -C` equivalent) written in Sweat. Input is processed in
64 KiB chunks through reusable buffers; hex digits come from a lookup
table, so dumping produces no per-byte allocations.

## Usage

```
shex [OPTIONS] [FILE]
```

Reads `FILE`, or standard input when `FILE` is omitted or `-`.

Default canonical view (16 bytes per row, grouped by 8, ASCII sidebar):

```
$ printf 'Hello, world!\n' | shex
00000000  48 65 6c 6c 6f 2c 20 77  6f 72 6c 64 21 0a        |Hello, world!.|
```

## Options

| Option | Meaning |
|---|---|
| `-c N`, `--cols N` | Bytes per line, 1..256 (default 16) |
| `-g N`, `--groups N` | Bytes per hex group, 0..256 (default 8; 0 or >= cols = one group) |
| `-s OFF`, `--seek OFF` | Skip `OFF` bytes first (decimal or `0x` hex); uses `lseek` on regular files, displayed offsets start at `OFF` |
| `-n LEN`, `--length LEN` | Stop after `LEN` bytes (decimal or `0x` hex) |
| `-u`, `--upper` | Uppercase hex digits |
| `-p`, `--plain` | Continuous plain hex, no offsets or ASCII sidebar |
| `-i`, `--include` | Emit the data as a Sweat `const DATA: Bytes = b"\\x.."` literal (Sweat consts cannot hold arrays) |
| `-r`, `--reverse` | Reconstruct raw binary from plain hex or a canonical shex/hexdump dump; invalid hex is rejected with exit 1 and nothing written |
| `--help` | Show usage |
| `--version` | Print `shex 0.1.0` |

Short value options accept attached values (`-c16`, `-s0x10`) and may be
combined with boolean shorts (`-pu`). `--` stops option parsing.

## Examples

```
shex file.bin                  # canonical dump
shex -c 32 -g 4 -u file.bin    # wider rows, uppercase
shex -s 0x1000 -n 64 file.bin  # 64 bytes at offset 0x1000
shex -p file.bin | shex -r > copy.bin
shex -i file.bin > data.swt    # Sweat const DATA: Bytes = b"\\x.."
shex -r < file.hexdump > file.bin
```

## Reverse format notes

`-r` accepts plain hex (whitespace ignored), canonical shex/`hexdump -C`
output (offset column and `|ascii|` sidebar ignored), and `xxd`-style
`offset:` lines. Odd-length hex, non-hex characters, and malformed hex
tokens are rejected before any output is written.

## Include format note

Sweat `const` declarations only support scalar types, so
`const DATA: [U8; N] = [...]` is rejected by the compiler (E1601).
`-i` therefore emits the equivalent compilable form
`const DATA: Bytes = b"\\xNN..."` with every byte hex-escaped.

## Exit codes

- `0` success
- `1` I/O error (e.g. missing file) or malformed `-r` hex input
- `2` invalid option or option value

## Building

```
./build/sweat-stage2 build apps/shex --release --strip --no-cache --human -o build/shex
```
