# Checked compact links in the SWB6 compiler cache (SWT-056)

The opt-in incremental baselines written by `check --incremental` and
`test --affected` live in one versioned, read-only-by-convention cache
image. This document fixes its layout, the owner rules for its compact
relative links, and the validation every reader and writer runs before
the payload is trusted.

## Image layout

```
offset  size  contents
0       16    H128 checksum over the payload (a, b little-endian)
16      96    header
16+96   32n   items:        per item, key(16) + body digest(16)
...     12m   import uses:  (owner item, module ordinal, import ordinal)
...     8e    call edges:   (source item, destination item)
...     32t   tests:        per test, key(16) + fingerprint(16)
```

Header (payload-relative):

| offset | field |
|---|---|
| 0 | magic `SWB6` |
| 4 | reserved/version word, must be 0 |
| 8 | raw-source hash (16) |
| 24 | interface hash (16) |
| 40 | dependency-interface key (16) |
| 56 | flags: bit0 clean, bit1 has-`@realtime`, bit2 checking |
| 60 | item count |
| 64 | import-use count |
| 68 | edge count |
| 72 | test count |
| 76..96 | zero padding |

Sections are contiguous, in the order above, with no trailing bytes:
total payload length is exactly
`96 + 32*n_items + 12*n_imp + 8*n_edges + 32*n_tests`.

## Compact links and owner rules

Import-use owners and edge endpoints are **compact relative links**:
a `u32` index whose byte target is `items_off + index * 32`. They are
never stored pointers, and a link is only meaningful inside the items
section that owns it. `swb6_validate` in `compiler/src/affected.swt`
enforces, for the whole image before any view is exposed:

1. **Envelope** — minimum length, valid H128 checksum, magic `SWB6`,
   reserved word 0, only known flag bits, zero header padding.
2. **Lengths** — counts within caps (1M items/tests, 4M imp-uses/edges)
   and the exact-total rule above; truncated or extended images fail.
3. **Items/tests** — keys unique within their section (a duplicated key
   would make key matching ambiguous). A probe exceeding 128 slots
   rejects the image to bound the cost of collisions.
4. **Import uses** — field 0 (owner) is a link into items:
   `owner < n_items`, i.e. it lands exactly on an item record boundary,
   never in the header, the imp-use payload, or past the section.
   Fields 1 and 2 are *foreign* ordinals (module, import within module),
   not cache links; replay bounds-checks them against the live program
   and skips ones that no longer resolve. Whole triples must be unique.
5. **Edges** — both endpoints link into items, no self-edge (the writer
   never emits one; direct recursion is represented by the item itself),
   and no duplicated `(source, destination)` pair. Cycles through other
   items are legal call graphs and are accepted; traversals are
   visited-guarded.
6. **Cross-image** — a structurally valid image from another program or
   compiler build still cannot be applied: the raw/interface/dependency
   hashes mix in the baseline identity and the compiler executable key,
   so a foreign image misses every hash and falls back to a full recheck.

On any failure the loader discards the **whole** baseline
(`fallback-corrupt-baseline` in `--affected` traces): affected selection
selects everything, incremental checking rechecks every body, and a
successful run rewrites a valid baseline. There is no partial trust —
previously out-of-range links were silently dropped per-record by
readers. The saver runs the same validation on the payload it built and
refuses to publish an image its own loader would reject.

## Compatibility

The `SWB6` format is unchanged; no version bump was needed. Images
written by the previous writer satisfy every rule above (unique keys,
in-section owners, no self/dup edges, zero padding), so existing caches
keep hitting. Only images no compliant writer produces are newly
rejected, and rejection costs one full recheck, after which a valid
baseline replaces them.

## Security note

H128 here is an unkeyed corruption checksum, not a MAC: anyone who can
write the cache can recompute it. Structural validation therefore does
not pretend to authenticate the cache; it guarantees that a malformed
or hand-crafted image — checksum valid or not — cannot index outside
its owner section, alias one record onto another, or smuggle pointers
into the compiler. Cache files are trusted local data; treat a cache
directory writable by an attacker as compromised input regardless.

## Cost (measured)

`tests/test_compact_links.py --benchmark` (200 functions + 200 tests,
local Linux build pinned to two logical CPUs; medians
include full process startup):

| path | median |
|---|---|
| `check` cold | 8.93 ms |
| `check --incremental` hit (checksum + full link validation) | 1.69 ms |
| `test --affected` hit | 1.73 ms |
| `test --affected`, valid-checksum corrupt link | 232.99 ms (full recheck + test run) |

Validation is a single O(records) pass with one hash insert per record
for the uniqueness rules, inside the hit path above; it adds no
measurable startup cost over the checksum alone at these sizes.
Resident memory is dominated by compiler startup: peak child RSS over
the benchmark process tree was 17,884 KiB (`ru_maxrss`, cumulative max).
The 200-item image is 20,912 bytes
(`16 + 96 + 400*32 + 0*12 + 200*8 + 200*32`, 52.3 bytes/item).

## Tests

`tests/test_compact_links.py` forges images with a **recomputed valid
H128 checksum** (a Python replica of the writer's hash, self-checked
against a pristine baseline) and asserts each is rejected wholesale and
then recovered by a rewrite: edge link past/far outside the items
section, edge self-loop, duplicate edge, wrong magic, nonzero reserved
word, unknown flag bit, nonzero padding, duplicate item/test keys,
trailing byte, truncated record, imp-use owner outside items,
duplicate imp-use triple, and a cross-image baseline. Regression
suites `tests/test_affected.py` and `tests/test_affected_reasons.py`
cover the compatible-format and reason-reporting behaviour.
