# sweat-tools

`sweat-tools` is a safe adoption and PATH symlink manager for the
Sweat CLI suite (the `blood-tools` equivalent). It discovers Sweat
binaries in a bin directory, reports the state of symlinks in a
target directory, and creates/removes symlinks without ever
clobbering system tools or user files by accident.

```sh
./build/sweat-stage2 build apps/sweat-tools --release --strip --no-cache -o build/sweat-tools

./build/sweat-tools list                              # what's available?
./build/sweat-tools status                            # what's linked where?
./build/sweat-tools link --all                        # native s* names (default)
./build/sweat-tools link --mode shadow --all          # rg/jq/fd/... names
./build/sweat-tools link sgrep sjq                    # selected tools
./build/sweat-tools unlink --all
./build/sweat-tools link --all --dry-run              # preview only
```

## Commands

- `list` — tools found in `--bin-dir` (human list or `--json` with
  per-tool `available`, `path`, and `aliases`).
- `status` — per-link state in `--target-dir`: `linked` (points at
  the expected Sweat binary), `unlinked`, `broken` (symlink target
  missing), `foreign` (symlink pointing elsewhere), or `occupied`
  (a regular file or other non-symlink owns the name).
- `link [TOOL ...]` / `--all` — create symlinks in `--target-dir`
  (created if needed). TOOL may be a Sweat name (`sgrep`) or any of
  its aliases (`rg`, `grep`, `jq`, …).
- `unlink [TOOL ...]` / `--all` — remove **only** symlinks whose
  resolved target lies inside `--bin-dir`. Regular files and
  third-party symlinks are refused (reported, exit 1).

## Options

| Option | Meaning |
|---|---|
| `--bin-dir DIR` | Directory containing Sweat binaries. Default: the executable's own directory when it contains Sweat tools, else `./build`. |
| `--prefix DIR`, `--target-dir DIR` | Directory receiving the symlinks (e.g. `~/.local/bin`). Default: `$HOME/.local/bin`. |
| `--mode sweat\|shadow` | `sweat` (default) links native names (`sgrep`, `sjq`); `shadow` links conventional names (`rg`/`grep`, `jq`, `fd`, `du`, `awk`, `diff`, `wc`, `sed`, `sort`, `b3sum`, `sha256sum`, `csv`, `bat`, `fzf`, `sd`, `toml`, `sqlite3`, `cat`, `cut`, `paste`, `uniq`, `head`, `tail`, `tar`, `gzip`, `zstd`, `cmp`, `comm`, `tr`, `ls`, `tree`, `stat`, `free`, `ps`, `curl`, `wget`, `yq`, `hex`, `base64`, `jwt`, `tee`, `pv`, `xargs`, `watch`, `timeout`). Shadow mode is opt-in so system tools are never shadowed accidentally. |
| `--all` | Apply to every known tool (unavailable tools are skipped when linking). |
| `-n`, `--dry-run` | Print planned actions; touches nothing (not even creating `--target-dir`). |
| `--force` | When linking, replace colliding symlinks/regular files. Without it, a collision is reported and linking that name fails with exit 1; other names still link. |
| `--json` | Structured JSON for `list`/`status`. |
| `--help`, `--version` | Help / `sweat-tools 0.1.0`. |

Exit status: `0` success, `1` collision or I/O error (including
unknown/unavailable tools and refused unlinks), `2` invalid option
or usage.

## Safety rules

- `link` never overwrites a regular file, a foreign symlink, or a
  broken symlink without explicit `--force`; already-correct links
  are kept (`already linked`).
- `unlink` only removes symlinks resolving into `--bin-dir` —
  regular files and foreign symlinks are refused and left intact.
- All targets are stored as absolute, normalized paths, so
  relative `--bin-dir`/`--prefix` values and `..` in link targets
  are handled consistently.
- On non-Linux targets symlink creation is unsupported (link
  planning, `list`, `status`, and collision checks still work;
  creation reports an error). Link targets are expected to be
  regular files in `--bin-dir`.
