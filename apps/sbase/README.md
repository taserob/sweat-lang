# sbase

Blazing-fast, zero-libc streaming RFC 4648 encoder/decoder in Sweat
(no `unsafe` code): `base64`, `base64url`, `base32`, `base32hex`, `hex`.

```
sbase [OPTIONS] [FILE]
```

Reads stdin when no file (or `-`) is given; multiple files are processed
in order. Encoded output matches GNU `base64`/`base32` byte-for-byte
(default 76-column wrap with trailing newline; `-w 0` disables wrapping
including the trailing newline).

## Options

- `--base64` (default), `--base64url`, `--base32`, `--base32hex`,
  `--hex` / `--base16`, or `-f FORMAT` with a format name.
- `-d`, `--decode` — decode. Structural errors (non-alphabet bytes,
  bad/truncated padding, dangling partial quanta) exit 1; output already
  streamed before the error stays streamed, as with GNU tools.
  ASCII whitespace (space, tab, CR, LF) is ignored by default.
  `--strict` additionally rejects whitespace and non-canonical trailing
  pad bits (a padded final character must have its unused low bits
  zero). Without `--strict`, non-canonical trailing bits are accepted
  (masking them, like Python's decoder), and a new quantum may follow a
  completed padded quantum (like GNU). Without `--no-pad`, a final
  unpadded partial quantum is an error.
- `-w N`, `--wrap N` — encoded line width, default 76; `0` disables.
- `--no-pad` — omit `=` padding when encoding; on decode allow an
  unpadded final quantum and reject `=` anywhere.

Exit codes: `0` success, `1` decode/I/O error, `2` invalid option.

## Performance notes

Streaming with reusable 64 KiB input / 128 KiB output buffers and
quantum-aligned reads (3-byte base64, 5-byte base32, 1-byte hex groups
carried across chunk boundaries) — no per-byte allocation. Encoding a
10 MB file takes tens of milliseconds.

## Build & test

```
./build/sweat-stage2 build apps/sbase --release --strip --no-cache --human -o build/sbase
python3 tests/test_sbase.py
```
