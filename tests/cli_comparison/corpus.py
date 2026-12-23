"""Recreate the flat CLI fixtures from Anomaly's cli-suite-corpus-v3.

Generator adapted from apps/bdev/bench/cli/corpus.blood at Blood v0.0.19.
Copyright (c) 2026 Anomaly. MIT license, included as ANOMALY-LICENSE.txt.
"""

from pathlib import Path
import hashlib
import json


def numbers(a, b, n):
    for _ in range(n):
        a, b = (a * 251 + 11) % 32749, (b * 241 + 7) % 32719
        yield a * 32719 + b


def make(root):
    root.mkdir()
    words = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu".split()
    with (root / "log50m.txt").open("w") as out:
        for i, r in enumerate(numbers(7, 11, 500000)):
            level = ("ERROR", "WARN", "DEBUG", "INFO")[min(3, r % 20)]
            flag = " NEEDLE_A" if i % 997 == 0 else ""
            out.write(
                f"2026-12-10T12:{i // 60 % 60:02}:{i % 60:02}Z level={level} svc=svc-{r % 32:02} host=node-{r % 128:03} req={i:07} ms={r % 900 + 1:03} trace={r:08x} msg={words[r % 12]}{flag}\n"
            )
    with (
        (root / "events.ndjson").open("w") as nd,
        (root / "array15m.json").open("w") as arr,
    ):
        arr.write("[")
        for i, r in enumerate(numbers(23, 17, 100000), 1):
            status = 500 if r % 10 == 0 else 404 if r % 5 == 0 else 200
            row = dict(
                id=i,
                level=("info", "warn", "error", "debug")[r % 4],
                status=status,
                ms=r % 900 + 1,
                user=f"u{r % 99999:05}",
                path=f"/api/v1/items/{r % 5000}",
                shard=r % 64,
                ok=status == 200,
                message=f"request {i} completed",
            )
            line = json.dumps(row, separators=(",", ":"))
            nd.write(line + "\n")
            arr.write(("," if i > 1 else "") + line)
        arr.write("]\n")
    regions = "us-east us-west eu-west eu-central ap-south".split()
    with (
        (root / "rows500k.tsv").open("w") as tsv,
        (root / "rows500k.csv").open("w") as csv,
    ):
        csv.write("id,region,bytes,ms,status\n")
        for i, r in enumerate(numbers(41, 29, 500000), 1):
            row = f"{i},{regions[r % 5]},{r % 100000},{r % 2000},{500 if r % 10 == 0 else 200}\n"
            csv.write(row)
            tsv.write(row.replace(",", "\t"))
    with (root / "nums500k.txt").open("w") as out:
        for r in numbers(53, 31, 500000):
            out.write(f"{r % 100001 - 50000}\n")


def verify(root):
    inputs = json.loads(Path("receipt.json").read_text())["inputs"]
    for name, digest in inputs.items():
        with (root / name).open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                raise ValueError(name + " differs from published fixture")
        print("Matched input:", name)


if __name__ == "__main__":
    make(Path("corpus"))
    verify(Path("corpus"))
