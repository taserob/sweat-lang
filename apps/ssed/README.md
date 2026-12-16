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

Equal-length global replacements modify the read buffer directly.
Memory grows with the longest record. See
[measurements](../ROADMAP.md#pipeline-measurements).
