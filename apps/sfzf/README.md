# sfzf

A fast fuzzy filter in the spirit of `fzf --filter`, written in Sweat.
It reads lines from stdin (or `--input FILE`), prints the lines matching
the query, best first, and exits.

```sh
./build/sweat-stage2 build apps/sfzf --release --strip --no-cache --human -o build/sfzf
printf 'foo\nfoobar\nbar\n' | build/sfzf fo
printf 'foo\nfoobar\nbar\n' | build/sfzf -f bar --no-sort
cat words.txt | build/sfzf --exact --limit 5 wor
python3 tests/test_sfzf.py
```

## Usage

```
sfzf [OPTIONS] [QUERY]
```

The query comes from `-f QUERY` / `--filter QUERY` or from one
positional argument. With no query (or an empty one) every line matches.

- `-i` forces case-insensitive matching. `+i` and `-s` force
  case-sensitive matching. The default is smart case, per term:
  insensitive unless the term contains an uppercase ASCII letter.
- `-e`, `--exact` selects exact substring matching instead of fuzzy
  subsequence matching. In fuzzy mode a term starting with `'` is also
  matched exactly.
- `-n N`, `--limit N` prints at most the first N matches (after sorting,
  unless `--no-sort` is given).
- `--score` prefixes each output line with its score and a tab.
- `--read0` reads NUL-separated records instead of lines. `--print0`
  terminates output records with NUL instead of a newline.
- `--no-sort` preserves input order instead of ranking by score.
- `--nth N` matches only against field N (1-based) of each line; the
  whole line is still printed. Fields are split on runs of spaces/tabs
  unless `-d DELIM` / `--delimiter DELIM` gives a single-byte delimiter
  (`\t` means tab).
- `--input FILE` reads from a file instead of stdin.
- `--` ends option parsing; the next argument is the query even if it
  starts with `-`.
- `--help` and `--version` print usage / `sfzf 0.1.0`.

## Query syntax (extended terms)

The query is split on spaces (a backslash-space is a literal space in a
term). Every positive term must match (AND); a line matching a negated
term is excluded.

- `foo bar` — both terms must match as subsequences.
- `!bar` — exclude lines matching `bar` (anchors may follow: `!^bar`,
  `!bar$`).
- `^foo` — anchored at the start of the candidate text.
- `bar$` — anchored at the end of the candidate text.
- `'foo` — exact substring term (as with `-e`).

## Matching and ranking

Fuzzy matching is subsequence matching scored fzf-style: matched
characters earn a base score plus boundary bonuses (start of text,
after a non-word or path separator), camelCase bonuses, a doubled
bonus for the first character, consecutive-run bonuses, and gap
penalties. A greedy forward scan finds candidate positions, a backward
pass tightens them, and the resulting positions are scored. Exact
matches are scored by their best occurrence's boundary bonus.

Output is sorted by score descending, then line length ascending, then
input order. `--no-sort` skips ranking. Non-matching lines are rejected
by the linear subsequence scan without allocating; only matched lines
are copied for output, so 100k+ lines filter in milliseconds.

Notes: matching is byte-oriented (ASCII case folding; non-ASCII bytes
compare as-is). With line input, one trailing CR is stripped from each
LF-terminated line. Matching is against the whole line unless `--nth`
is given.

## Exit status

- `0` — at least one match was printed.
- `1` — no matches.
- `2` — usage error or I/O error (message on stderr, prefixed `sfzf:`).
