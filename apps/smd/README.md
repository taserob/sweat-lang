# smd

`smd` is a fast, clean, zero-libc Markdown renderer written in Sweat. It
renders Markdown to styled terminal ANSI (the default), safe semantic
HTML5, or plain text, and can print a headings outline instead.

## Usage

```
smd [OPTIONS] [FILE ...]
```

Reads stdin when no file is given (or for `-`). Options:

- `--html` — semantic HTML5 output
- `--ansi` — styled terminal output (default)
- `--plain`, `--color=never` — plain text without ANSI escapes
- `--width N`, `-w N` — word-wrap width for ANSI/plain output (default 80)
- `--toc` — emit the headings outline only
- `--help`, `--version`

Exit status: `0` on success, `1` on I/O error, `2` on invalid option.

## Supported Markdown

Block: ATX and setext headings, fenced code blocks (``` ``` ``` / `~~~`,
with language tag), indented code blocks, blockquotes, unordered, ordered
and task lists, thematic breaks, and GFM pipe tables with alignment.

Inline: bold, italic, strikethrough, inline code, links, images,
autolinks, entities, and backslash escapes.

## Safety

In `--html` mode all text is HTML-escaped and dangerous link/image URL
schemes (`javascript:`, `vbscript:`, `data:text/html`) are dropped, so
untrusted Markdown cannot inject markup. In `--ansi` mode raw
ESC/control bytes from the input are stripped, so input cannot spoof
terminal escape sequences.

Build with:

```
./build/sweat-stage2 build apps/smd --release --strip --no-cache --human -o build/smd
```
