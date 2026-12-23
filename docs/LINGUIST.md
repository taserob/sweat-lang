# Registering Sweat with GitHub Linguist

GitHub's repository **Languages** bar and `.swt` syntax highlighting are powered by [`github-linguist/linguist`](https://github.com/github-linguist/linguist).

## What works today

1. **MIT-licensed standalone TextMate grammar repository:** [`https://github.com/taserob/grammar`](https://github.com/taserob/grammar) (`scopeName: source.sweat`, `fileTypes: ["swt"]`, MIT license).
2. **Representative MIT-licensed `.swt` sample:** `samples/job_digest.swt` in `taserob/grammar` (type-checked with `sweat check`).
3. **Repository [`.gitattributes`](../.gitattributes):** `*.swt linguist-language=Sweat linguist-detectable=true` identifies the language on installations with a Sweat entry. First-party `.swt` tests and tools remain eligible for counting. These attributes cannot register a new language on GitHub.
4. **MIT License & Trademark Policy:** [LICENSE](../LICENSE) and [TRADEMARK.md](../TRADEMARK.md).

For immediate highlighting in VS Code, install the [Sweat extension](../editors/vscode) or use the standalone grammar. GitHub's web interface needs a merged and deployed Linguist release containing Sweat. The [current language list](https://github.com/github-linguist/linguist/blob/main/lib/linguist/languages.yml) has no Sweat entry as of December 2026.

## Evidence needed for submission

Per [`github-linguist/linguist/CONTRIBUTING.md`](https://github.com/github-linguist/linguist/blob/main/CONTRIBUTING.md#language-extension-and-filename-usage-requirements), Linguist requires:
- At least **2,000 files** indexed in the last year, excluding forks, for an extension used multiple times per repository.
- A reasonable spread across independent public repositories. Reviewers may exclude owners accounting for a high proportion of results.

Inspect [all non-fork matches](https://github.com/search?q=path%3A%2F%5C.swt%24%2F+NOT+is%3Afork&type=code) and [matches excluding the primary owner](https://github.com/search?q=path%3A%2F%5C.swt%24%2F+NOT+is%3Afork+NOT+user%3Ataserob&type=code). Check the contents: Siebel templates, test data and some patches also end in `.swt`. The raw extension total overstates Sweat adoption. [hbench](https://github.com/hlangdev/hbench/blob/4e7ca038fde5e7cddbbf3ed79b16fb2cc7f731b6/benchmarks/03_matmul/bench.swt) is an example of independent Sweat use. The REST code search API uses a different index from the web search; its counts are indicative only.

## Exact Linguist PR Steps (Once Usage Threshold Is Met)

1. Add `Sweat` to `lib/linguist/languages.yml`:

```yaml
Sweat:
  type: programming
  color: "#E85D04"
  extensions:
  - ".swt"
  tm_scope: source.sweat
  ace_mode: text
```

2. Add the MIT grammar from `taserob/grammar` using Linguist's `script/add-grammar`. **Check the destination first.** At [Linguist ebda35e](https://github.com/github-linguist/linguist/blob/ebda35ed17a8c60935e25f0a9845507b1417e479/.gitmodules), `vendor/grammars/grammar` belongs to Erlang. The script derives the directory from the repository basename. Use a distinct submodule path such as `vendor/grammars/sweat-grammar` in a local copy of the script, or use a uniquely named grammar repository. Leave Erlang's registration intact. Run the grammar compiler and license checks as part of that script.

3. Copy [job_digest.swt](https://github.com/taserob/grammar/blob/main/samples/job_digest.swt) and representative small, licensed production samples into `samples/Sweat/`. Verify detection in `test/test_blob.rb`.
4. Generate the unique `language_id`:

```sh
script/update-ids
```

5. Run `bundle exec rake test` and `bundle exec script/cross-validation --test`. Once the usage requirements are met, use the upstream PR template, link the search evidence and original source of each sample, and state each license.
