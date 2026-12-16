# Registering Sweat with GitHub Linguist

GitHub's repository **Languages** bar and `.swt` syntax highlighting are powered by [`github-linguist/linguist`](https://github.com/github-linguist/linguist).

## Prerequisites Already Completed

1. **MIT-licensed standalone TextMate grammar repository:** [`https://github.com/taserob/grammar`](https://github.com/taserob/grammar) (`scopeName: source.sweat`, `fileTypes: ["swt"]`, MIT license).
2. **Representative MIT-licensed `.swt` sample:** `samples/job_digest.swt` in `taserob/grammar` (type-checked with `sweat check`).
3. **Repository `.gitattributes`:** Excludes `tests/`, `tools/`, `docs/`, and `editors/` from language statistics.
4. **MIT License & Trademark Policy:** [LICENSE](../LICENSE) and [TRADEMARK.md](../TRADEMARK.md).

## Usage Threshold Gate

Per [`github-linguist/linguist/CONTRIBUTING.md`](https://github.com/github-linguist/linguist/blob/main/CONTRIBUTING.md#language-extension-and-filename-usage-requirements), Linguist requires:
- At least **2,000 `.swt` files** indexed on GitHub Code Search in the last year across distinct public `:user/:repo` repositories (excluding forks and excluding `-user:taserob`).

## Exact Linguist PR Steps (Once Usage Threshold Is Met)

1. Add `Sweat` to `lib/linguist/languages.yml`:

```yaml
Sweat:
  type: programming
  color: "#E85D04"
  extensions:
  - ".swt"
  tm_scope: source.sweat
  ace_mode: rust
  codemirror_mode: rust
  codemirror_mime_type: text/x-rustsrc
```

2. Add the grammar from `taserob/grammar`:

```sh
script/add-grammar https://github.com/taserob/grammar
```

3. Copy `samples/job_digest.swt` (and any additional representative `.swt` samples) into `samples/Sweat/`.
4. Generate the unique `language_id`:

```sh
script/update-ids
```

5. Run Linguist's test suite (`bundle exec rake test`) and open the PR linking the GitHub Code Search URL (`path:*.swt -user:taserob`).
