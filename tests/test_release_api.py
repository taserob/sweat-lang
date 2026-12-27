"""Published release selection and compatibility checks use independent inputs."""

import argparse
import json
from pathlib import Path
import tempfile

from release_api import compare, previous_stable, signatures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    compiler = parser.parse_args().compiler.resolve()

    def release(tag, **overrides):
        return {"tag_name": tag, "draft": False, "prerelease": False,
                "published_at": "2026-12-01T00:00:00Z", **overrides}

    records = [release(f"v{x}") for x in ("1.3.0", "1.2.8", "1.2.7", "1.2.4", "1.2.10",
                                          "1.02.9", "1.2.9-alpha", "1.2.9+build", "1.2.9.0")]
    records += [release("v1.2.9", draft=True), release("v1.2.9", prerelease=True),
                release("v1.2.9", published_at=None), release("1.2.9"), {}, release(None)]
    assert previous_stable("1.2.8", records) == "v1.2.7"
    assert previous_stable("1.2.7", records) == "v1.2.4"
    assert previous_stable("1.2.10", [records[4:], records[:4]]) == "v1.2.8"
    assert previous_stable("1.2.11", records[::-1]) == "v1.2.10"
    for target in ("1.2.4", "1.3", "v1.3.0", "1.3.0-dev", "01.3.0"):
        try:
            previous_stable(target, records)
        except ValueError:
            continue
        raise AssertionError(target)

    module = dict(name="std.sample", consts=[], types=[], functions=[], errors=[],
                  structs=[dict(name="Pair", fields=["a: Int", "b: Int"], methods=["fn x()"])])
    revised = dict(module, structs=[dict(module["structs"][0], doc="edited")])
    assert signatures([module]) == signatures([revised])
    revised["structs"][0]["fields"] = ["b: Int", "a: Int"]
    assert signatures([module]) - signatures([revised])
    with tempfile.TemporaryDirectory(prefix="api-compat-") as tmp:
        old, new = Path(tmp) / "old", Path(tmp) / "new"
        src = Path("packages/pkg/src/lib.swt")
        text = "module pkg\npub fn get(i: Int) -> Int {\n  requires i > 0\n  i\n}\n"
        for root in (old, new):
            for path in ("compiler", "docs/agent", src.parent):
                (root / path).mkdir(parents=True)
            (root / "compiler/sweat.json").write_text('{"version":"1.0.0"}')
            (root / "docs/agent/dictionary.json").write_text(json.dumps(
                dict(modules=[module], language=dict(module_count=1, version="1.0.0"))))
            (root / "packages/pkg/sweat.json").write_text('{"name":"pkg"}')
            (root / src).write_text(text)
        assert compare(compiler, old, new)["ok"]
        for change in (text.replace("i > 0", "i > 1"), text.replace(" ->", " io ->"),
                       text.replace("fn get", "fn read")):
            (new / src).write_text(change)
            result = compare(compiler, old, new)
            assert not result["ok"] and "pkg" in result["changed"], result
        (new / "packages/pkg/sweat.json").unlink()
        result = compare(compiler, old, new)
        assert not result["ok"] and result["packages_removed"] == ["pkg"]
    print("Stable release selection, dictionary, signature, effect and contract checks passed")


if __name__ == "__main__":
    main()
