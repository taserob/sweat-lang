"""Offline API comparison against the last published stable Sweat release."""

import argparse
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
NUMBER = r"(0|[1-9][0-9]*)"
VERSION = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}")


def previous_stable(target, releases):
    """GitHub releases can arrive flat or paginated, in any publication order."""
    limit = VERSION.fullmatch(target)
    if not limit or not isinstance(releases, list):
        raise ValueError("expected a stable target X.Y.Z and a JSON release list")
    limit = tuple(map(int, limit.groups()))
    eligible = {}
    for page in releases:
        for release in page if isinstance(page, list) else [page]:
            if not isinstance(release, dict):
                raise ValueError("invalid release record")
            tag = release.get("tag_name")
            if (release.get("draft") is not False or release.get("prerelease") is not False
                    or not release.get("published_at") or not isinstance(tag, str)
                    or not tag.startswith("v")):
                continue
            match = VERSION.fullmatch(tag[1:])
            if match:
                version = tuple(map(int, match.groups()))
                if version < limit:
                    eligible[version] = tag
    if not eligible:
        raise ValueError(f"no published stable release before {target}")
    return eligible[max(eligible)]


def baseline(public, tag, commit, dest):
    def git(*args):
        return subprocess.check_output(["git", "-C", public, *args], timeout=60)

    revision = git("rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}").decode().strip()
    if revision != commit:
        raise ValueError(f"{tag} resolves to {revision}, expected verified commit {commit}")
    raw = git("archive", "--format=tar", revision, "compiler/sweat.json",
              "docs/agent/dictionary.json", "packages")
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        for entry in tar:
            if entry.isdir():
                continue
            path = Path(entry.name)
            if not entry.isfile() or path.is_absolute() or ".." in path.parts:
                raise ValueError(f"unexpected entry {path} in baseline")
            (dest / path.parent).mkdir(parents=True, exist_ok=True)
            (dest / path).write_bytes(tar.extractfile(entry).read())
    if "v" + json.loads((dest / "compiler/sweat.json").read_text())["version"] != tag:
        raise ValueError("baseline version disagrees with published tag")


def signatures(modules):
    """Keep field/variant ordering; exclude descriptive prose and method order."""
    result = set()
    for module in modules:
        name = module["name"]
        result.add(name)
        for key in ("consts", "types", "functions", "errors"):
            for decl in module[key]:
                result.add(f"{name}::{decl}")
        for ty, methods in module.get("builtin_impls", {}).items():
            result.update(f"{name}::{ty}::{method}" for method in methods)
        for key, kind in (("structs", "struct"), ("enums", "enum"),
                          ("traits", "trait"), ("effects", "effect")):
            for item in module.get(key, []):
                owner = f"{name}::{kind} {item['name']}"
                members = item.get("fields", item.get("variants", []))
                if kind in ("trait", "effect"):
                    members = sorted(item.get("operations", item.get("methods", [])))
                result.add(owner + " {" + ", ".join(members) + "}")
                result.update(f"{owner}::{method}" for method in item.get("methods", []))
    return result


def compare(compiler, old, current):
    def stdlib(root):
        data = json.loads((root / "docs/agent/dictionary.json").read_text())
        if data["language"]["version"] != json.loads((root / "compiler/sweat.json").read_text())["version"]:
            raise ValueError(f"stale dictionary version in {root}")
        if not data["modules"] or len(data["modules"]) != data["language"]["module_count"]:
            raise ValueError(f"incomplete dictionary in {root}")
        return signatures(data["modules"])

    def packages(root):
        return {p.parent.name for p in (root / "packages").glob("*/sweat.json")}

    before, after = stdlib(old), stdlib(current)
    prior, now = packages(old), packages(current)
    if not prior:
        raise ValueError("empty baseline package inventory")
    report = dict(stdlib_removed=sorted(before - after), stdlib_added=sorted(after - before),
                  packages_removed=sorted(prior - now), packages_added=sorted(now - prior),
                  packages_checked=len(prior & now), changed={})
    failed = bool(before - after or prior - now)
    with tempfile.TemporaryDirectory(prefix="sweat-api-") as work:
        for name in sorted(prior & now):
            snapshot = Path(work) / f"{name}.api"
            pkg = Path("packages") / name
            subprocess.run([compiler, "api-check", old / pkg, "--contracts", "--snapshot", snapshot],
                           check=True, stdout=subprocess.DEVNULL, timeout=60)
            proc = subprocess.run([compiler, "api-check", current / pkg, "--contracts",
                                   "--check", snapshot, "--json"], stdout=subprocess.PIPE, timeout=60)
            if proc.returncode not in (0, 1):
                proc.check_returncode()
            diff = json.loads(proc.stdout)
            failed |= bool(proc.returncode or diff["breaking"] or diff["contracts_changed"])
            if any(diff.values()):
                report["changed"][name] = diff
    return dict(report, ok=not failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--public", type=Path, required=True, help="trusted public snapshot repository")
    parser.add_argument("--releases", type=Path, required=True, help="GitHub releases JSON")
    parser.add_argument("--commit", required=True, help="verified full public baseline commit ID")
    parser.add_argument("--target", default=json.loads((ROOT / "compiler/sweat.json").read_text())["version"])
    args = parser.parse_args()
    tag = previous_stable(args.target, json.loads(args.releases.read_text()))
    with tempfile.TemporaryDirectory(prefix="sweat-baseline-") as directory:
        old = Path(directory)
        baseline(args.public, tag, args.commit, old)
        report = compare(args.compiler.resolve(), old, ROOT)
    print(json.dumps(dict(target=args.target, baseline=tag, commit=args.commit, **report), indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
