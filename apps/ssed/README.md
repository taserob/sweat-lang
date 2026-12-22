# ssed

```sh
printf 'old old\n' | build/ssed 's/old/new/g'
build/ssed -e 's#src/app#src/cli#' files.txt
```

Apply one literal substitution to stdin or each named file. The default
replaces the first occurrence per LF-delimited record. A trailing `g`
replaces all nonoverlapping occurrences. Choose a delimiter byte absent
from both strings. The search must be nonempty and cannot contain LF.
Regular expressions, escape expansion, backreferences and in-place file
editing are unsupported. The final newline is preserved when present.

On an input error, `ssed` writes the output already produced, reports the
error and stops with status 1. A failed output write also returns status 1.

Equal-length global replacements can modify the read buffer directly.
For substitutions that keep or reduce the byte length, `ssed` can also
transform a short group of lines once and reuse its output after checking
that the input repeats exactly. Memory grows with the longest record. See
[measurements](../ROADMAP.md#pipeline-measurements).
