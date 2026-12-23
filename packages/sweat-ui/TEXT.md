# Text layout, shaping, bidi and rendering (SWT-079 / SWT-080)

`sweat_ui.text` builds **one measured layout** per text block and uses
that same layout for wrapping, ellipsizing, caret geometry, selection,
hit testing and drawing. There is no separate "measure a prefix"
geometry any more: every caret stop, click and highlight is derived
from the shaped clusters of the layout that was drawn.

| Module | Responsibility |
|---|---|
| `sweat_ui.text` | `TextEngine` (font chain measurement), `TextLayout` pipeline, caret/hit/selection geometry, scene drawing |
| `sweat_ui.text_bidi` | UAX #9 embedding levels and L2 visual order |
| `sweat_ui.text_break` | UAX #14 line-break classes and opportunities |
| `sweat_ui.text_hb` | Optional HarfBuzz shaping adapter (`--features harfbuzz --link-c`); a no-op stub in the default build |
| `sweat_ui.text_render` | Glyph-accurate rasterization of a layout into an `Image` |

## Pipeline

Per paragraph (hard breaks are BK/CR/LF/PS graphemes; CRLF stays one
cluster):

1. **Grapheme clusters** from `std.unicode` (UAX #29 extended clusters:
   combining sequences, ZWJ emoji, flag pairs, Indic conjuncts).
2. **Bidi levels** per codepoint (UAX #9: P2/P3 base direction, X9
   removal, X2–X5 embedding/override stack, W1–W7, N1/N2, I1/I2), then
   a level per cluster.
3. **Shaped units** measured from the font chain: per-codepoint glyph
   advances with kerning between same-font neighbours, zero advances
   for variation selectors/ZWJ/emoji modifiers/keycap, Arabic
   lam–alef presentation forms, and single-advance measurement for
   ZWJ emoji sequences and keycaps. With the `harfbuzz` feature each
   contiguous level run is shaped by HarfBuzz instead (segments that
   fail keep the pure measurement and set `COV_HB_FALLBACK`).
4. **Line breaking** (UAX #14): greedy wrap at the last legal
   opportunity; a word wider than the view breaks between grapheme
   clusters. Trailing spaces are trimmed from soft-wrapped lines.
5. **Visual order** (UAX #9 L2, with L1 trailing-whitespace reset) and
   per-cluster `x` positions for the requested alignment
   (`TEXT_ALIGN_START/LEFT/RIGHT/CENTER`; start means left for LTR
   paragraphs and right for RTL paragraphs).

Logical order is never lost: clusters keep logical byte `start`/`end`
offsets, so copy (`slice_logical`) and search (`index_of_logical`)
work in logical text even when display order differs.

## API

```sweat
use std.font (Font)
use sweat_ui.color (Color)
use sweat_ui.text (TextEngine, TextLayoutOptions, CaretPos, AFFINITY_LEADING, TEXT_ALIGN_CENTER)
use sweat_ui.text_bidi (BASE_RTL)
use sweat_ui.text_hb (HbShaper)
use sweat_ui.text_render (render_layout_image)

fn text_example(font: Font, more: List[Font], bytes: Bytes, text: String, size: F64, width: F64, off: USize, x: F64, y: F64, start: USize, end: USize, needle: String) io fails String -> Unit {
  var engine = TextEngine.new()                        // bitmap fallback (5x7 cells via the scene rasterizer)
  engine = TextEngine.with_font(font)                  // one TrueType font
  engine = TextEngine.with_fallbacks(font, more)       // per-codepoint fallback chain
  let laid = engine.layout(text, size, width)          // width 0 = unbounded
  var opts = TextLayoutOptions.new(size, width)
  opts.base_dir = BASE_RTL                             // or BASE_AUTO (default) / BASE_LTR
  opts.align = TEXT_ALIGN_CENTER
  opts.max_lines = 3usize
  opts.ellipsis = true                                 // fill last kept line with "..."
  let laid2 = engine.layout_ex(text, opts)
  let caret = laid.caret(CaretPos(offset: off, affinity: AFFINITY_LEADING, line: 0usize))
  let pos = laid.hit_test_at(x, y, 0.0, 0.0)
  let rects = laid.selection_rects_at(start, end, 0.0, 0.0)
  let found = laid.index_of_logical(needle)
  var shaper = HbShaper.open(bytes)?                   // io: validated bytes -> DynLib (opt-in build)
  let laid_hb = engine.layout_with_shaper(text, size, width, ref shaper)
  let image = render_layout_image(ref engine, ref laid_hb, 512usize, 128usize, Color.rgb(0u8, 0u8, 0u8))?
  shaper.close()
}
```

Layout fields used above: `laid.lines[i].clusters[j]` (visual order;
`.start`/`.end` logical bytes, `.level`, `.x`, `.width`, `.glyphs`),
`laid.missing` (per-codepoint `.notdef` spans in font modes),
`laid.coverage` (`COV_*` flags, see below) and `laid.breaks`
(hard-break byte ranges).

Compatibility: `measure`, `wrap`, `ellipsis` and `draw_wrapped` keep
their signatures. `measure` is now the widest unwrapped line,
`wrap` returns logical line slices (word-aware; trailing soft-break
spaces trimmed), and `draw_wrapped` paints the shared layout.
`TextEngine.draw_layout(scene, rect, layout, color, sel…, caret,
caret_color)` additionally paints selection quads and a caret bar.

Caret affinities: `AFFINITY_LEADING` sticks to the following cluster
(its visual leading edge), `AFFINITY_TRAILING` to the preceding one.
At a direction boundary the two land on different x positions; inside
a run they coincide. Offsets inside a cluster or hard break snap to
the affinity's legal boundary. Hit testing is the inverse operation
at cluster midpoints; exact shared edges canonicalize to one of the
two affinities (same logical offset, documented in `hit_test_at`).

## Coverage reporting

`TextLayout.coverage` bits report where pure measurement is an
approximation rather than a claim:

| Flag | Meaning |
|---|---|
| `COV_MISSING_GLYPH` | Some codepoints matched no font (`.notdef` used; see `missing`) |
| `COV_ARABIC_JOINING` | Arabic text in pure mode: lam–alef presentation forms are shaped, other contextual joining forms are not |
| `COV_INDIC_REORDER` | Indic virama/i-matra clusters present; pure mode sums glyph advances without reordering or conjunct ligatures |
| `COV_GSUB_LIGATURE` | `fi`/`fl`/`ff` sequences present; GSUB ligatures only apply via HarfBuzz |
| `COV_COLOR_EMOJI` | Emoji in pure mode: measured as one monochrome cluster, no color glyphs |
| `COV_HB_FALLBACK` | HarfBuzz was requested but a segment fell back to pure shaping |
| `COV_BIDI_EXPLICIT` | Explicit embedding or isolate controls present; isolates are simplified (see below) |
| `COV_SA_BREAK` | South/Southeast Asian letters present; dictionary line breaking is unavailable, so they wrap like `AL` |

## Rendering

Two paths produce pixels from the same layout:

- `TextEngine.draw_layout` pushes one scene text primitive per
  cluster at its laid-out `x`, in visual order, after painting the
  selection. Positions, order and advances are layout-exact; glyph
  shapes come from the scene renderer's (single) font, so
  fallback-font and ligature glyphs are **not** drawn by this path.
- `sweat_ui.text_render.render_text_image` / `render_layout_image`
  rasterize each cluster's `GlyphPlacement` records (font index,
  glyph id, advance, x/y offsets) with `std.font` at 1/64-pixel
  positions into an `Image`. This is the glyph-accurate path: it
  draws fallback-font glyphs, lam–alef presentation glyphs and
  HarfBuzz ligatures. It fails for the bitmap engine (no glyphs).
  Color emoji fonts (CBDT/COLR) cannot be rasterized by the
  glyf-only `std.font` rasterizer; those glyphs are skipped and
  reported through `COV_COLOR_EMOJI` in pure mode.

## Optional HarfBuzz build

```bash
./build/sweat-stage2 build packages/sweat-ui --features harfbuzz --link-c --no-cache -o build/sweat-ui-hb
```

This links libc and loads `libharfbuzz.so.0` through `std.ffi`
`DynLib` inside the explicit `io` initializer
`HbShaper.open(bytes) io fails String`. The shaper is a
caller-owned resource: `TextEngine` never stores it (engines stay
copyable in every build), and shaping is opted into per layout
via `layout_with_shaper(text, size, width, ref shaper)` or
`layout_ex_with_shaper(text, opts, ref shaper)`.
`open` is the only dynamic-loading site: it validates the font
bytes first (bounded to `HB_MAX_FONT_BYTES`, sfnt magic, and a
`std.font` parse), retains those exact bytes for the HarfBuzz
blob (no file-path reopening), resolves every symbol up front,
and checks every allocation and return; on any failure it
releases what it acquired and fails. `HbShaper.close()` destroys
buffer/font/face/blob and closes the library (idempotent, and
also run from `Drop`). `shape_run` validates segment bounds and
UTF-8, copies the segment into a bounded `CString`, and checks
glyph count and cluster bounds against the segment length
before reading glyph arrays. Shaping engages only when the
borrowed shaper `is_enabled()`; a failed open leaves the pure
engine untouched, and `layout`/`layout_ex` always run the pure
path with a disabled null shaper internally. The default build contains no
dynamic-loading code (`open` is a failing stub) and does not
link libc.
Note: `sweat test` cannot link the native library, so the
HarfBuzz reference assertions are exercised by
`tests/test_ui_text.py` (build + differential run) instead of
`sweat test --features harfbuzz`.

Reference shaping captured from libharfbuzz 0.61520 at
`hb_font_set_scale(font, upem, upem)` (design units):

| Font | Text | HarfBuzz glyphs (gid, cluster, x_advance) |
|---|---|---|
| Noto Serif | `fi` | `(2148, 0, 663)` — one ligature glyph |
| Noto Sans Arabic | `لا` | `(10, 2, 363), (73, 0, 219)` visual order |
| Noto Sans Arabic | `سلام` | `(74, 6, 484), (11, 4, 379), (71, 2, 220), (37, 0, 784)` = 1867 |
| Noto Sans Devanagari | `क्षि` | `(551, 0, 259), (90, 0, 717)` — reordered i-matra first |
| Liberation Serif | `e` + U+0301 | `(171, 0, 909)` — precomposed glyph |

Pure mode matches the combining-accent total (base advance +
mark advance + kern) and the lam–alef cluster boundary (one cluster,
presentation-form glyph `U+FEFB/FEFC` when the font provides it);
Arabic contextual forms, Indic reordering/conjuncts and GSUB
ligatures are HarfBuzz-only and flagged above.

## Deliberate simplifications

- UAX #9: N0 bracket pairing is skipped (brackets resolve as
  neutrals); isolates (`LRI/RLI/FSI/PDI`) do not open a new sequence;
  levels cap at 125.
- UAX #14: LB30's East-Asian-width condition on `OP`/`CP` and the
  full LB25 numeric regexes are approximated pairwise; `CJ` resolves
  to `NS` (non-strict); South Asian scripts wrap as `AL` (no
  dictionary); space-skipping rules (LB14/LB16) look back one unit.
- `TextInputState` in `widgets.swt` still positions its caret with
  `measure(text[..cursor])`; migrating it to `TextLayout.caret` is
  widget work (SWT-077), now possible with this API.
- The HarfBuzz shaper is caller-owned: borrow it per layout with
  `layout_with_shaper` (or `layout_ex_with_shaper`), and release it
  with `close()`/Drop when done; engines themselves stay copyable.
  rely on `Drop`) to release the library handle promptly.

## Tests

```bash
./build/sweat-stage2 test packages/sweat-ui
./build/sweat-stage2 build packages/sweat-ui --no-cache -o build/sweat-ui-demo
./build/sweat-stage2 build packages/sweat-ui --features harfbuzz --link-c --no-cache -o build/sweat-ui-hb
python3 tests/test_sweat_ui.py --compiler ./build/sweat-stage2
python3 tests/test_ui_text.py --compiler ./build/sweat-stage2
```

Inline fixtures pin: word wrapping and over-wide words, CRLF and
empty lines, CJK breaks with closing-punctuation protection,
Hebrew/English/Arabic-number bidi levels and visual order, both
caret affinities at a direction boundary, hit-test round-trips at
cluster midpoints, selection rects across a bidi boundary, logical
search/copy, max-lines ellipsis, combining-sequence measurement,
lam–alef merging, fallback-chain coverage and missing-glyph
reporting, plus the HarfBuzz reference advances above (skipped
where the pinned font file is not installed).
`tests/test_ui_text.py` additionally builds a probe against this
package twice — default (backend-unavailable controls: garbage
and truncated font bytes rejected, pure shaping still correct)
and `--features harfbuzz --link-c` (differential glyphs/widths
against the pinned reference table) — and checks that the
default binary carries no `PT_INTERP` and that this document
names only the current API.
