# sterm

A clean, zero-libc terminal emulator / ANSI screen-buffer and PTY runner,
built on `packages/sweat-ui` (`sweat_ui.terminal` +
`sweat_ui.terminal_tty`) — Sweat's standalone `bterm` equivalent.

`sterm` parses an ANSI/VT byte stream (from stdin, `--input FILE`, or a
child command's stdout) into a real `cols × rows` screen grid and dumps the
final rendered screen as plain text, structured JSON, or clean re-encoded
ANSI. With `--tui` (or automatically when stdin/stdout are a TTY) it opens
an interactive raw-mode terminal frame and echoes typed keys through the
same parser, restoring termios on exit.

## Usage

```
sterm [OPTIONS] [-- CMD [ARGS ...]]
```

Options:

- `--tui` — interactive terminal (default when attached to a TTY)
- `--headless` — render input and dump the final screen (default dump: text)
- `--smoke` — render a built-in ANSI sample (no input needed)
- `--dump-text` — dump the final screen as plain text
- `--dump-json` — dump `{"cols":N,"rows":N,"cursor_x":N,"cursor_y":N,"lines":[...]}`
- `--ansi` — re-encode the final screen as clean ANSI escape sequences
- `--input FILE` — read VT input from FILE instead of stdin
- `--cols N`, `--rows N` — screen size (defaults 80×24; max 1024×512)
- `--theme dark|light` — terminal theme (affects `--ansi` re-encoding)
- `--help`, `--version` (`sterm 0.1.0`)

The VT parser handles CSI cursor movement (`A`/`B`/`C`/`D`/`H`/`f`/`G`/`d`),
erase in display/line (`J`/`K`), insert/delete chars and lines (`@`/`P`/`L`/`M`/`X`),
scroll regions (`r`), save/restore cursor (`s`/`u`, ESC 7/8), SGR colors
(standard/bright, 256-color, 24-bit RGB, bold/dim/underline/reverse),
 carriage return, line feed, tab, backspace, scrolling with a 10k-line
scrollback, and UTF-8 decoding with sanitization of invalid sequences and
control characters. String sequences (OSC/DCS/APC/PM/SOS) are consumed and
ignored (BEL or ST terminated).

Exit codes: `0` success, `1` I/O or child error, `2` invalid option.

## Examples

```sh
# Render captured terminal output as text
sterm --headless --dump-text < capture.bin

# Structured dump for scripts
printf '\e[31mRED\e[0m ok\r\n' | sterm --headless --dump-json

# Run a command and capture its rendered screen
sterm --headless --dump-text -- /bin/sh -c 'printf "hi\n"'

# Re-emit a clean ANSI frame
sterm --ansi --input capture.bin > clean.ansi

# Interactive terminal
sterm --tui --theme light --cols 120 --rows 40
```

## Build

```sh
./build/sweat-stage2 build apps/sterm --release --strip --no-cache --human -o build/sterm
./build/sweat-stage2 build apps/sterm --release --strip --no-cache --target aarch64-linux -o /tmp/sterm-arm
./build/sweat-stage2 build apps/sterm --release --strip --no-cache --desktop-runtime --target macos-aarch64 -o /tmp/sterm-mac
./build/sweat-stage2 build apps/sterm --release --strip --no-cache --desktop-runtime --target windows-x64 -o /tmp/sterm-win.exe
```
