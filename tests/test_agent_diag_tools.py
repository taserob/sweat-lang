#!/usr/bin/env python3
"""Integration tests for diagnostic confidence/retry metadata, `sweat context`, and `sweat grammar`.

Run after `main.swt` wires `context` and `grammar` subcommands:
    python3 tests/test_agent_diag_tools.py --compiler ./build/sweat-stage2
"""

import argparse
import json
import math
import os
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(compiler: str, *args: str, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [compiler, *args],
        cwd=cwd or str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


def check_pos(pos: dict) -> None:
    assert set(pos.keys()) == {"line", "col", "byte"}
    for v in pos.values():
        assert isinstance(v, int) and v >= 0


def check_span(sp: dict) -> None:
    assert set(sp.keys()) == {"file", "start", "end"}
    assert isinstance(sp["file"], str)
    check_pos(sp["start"])
    check_pos(sp["end"])


def test_grammar_json_schema_and_diag(compiler: str) -> None:
    sr = run(compiler, "grammar", "--format", "json-schema")
    assert sr.returncode == 0, sr.stderr
    schema = json.loads(sr.stdout)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    for req in ("version", "severity", "code", "confidence", "retry", "message", "primary", "notes", "fixes"):
        assert req in schema["required"], req
    assert "confidence" in schema["$defs"]["fix"]["required"]

    with tempfile.TemporaryDirectory() as td:
        bad = Path(td) / "bad.swt"
        bad.write_text("fn main() {\n  let x = unknown_name_xyz\n}\n", encoding="utf-8")
        cr = run(compiler, "check", str(bad), "--json")
        assert cr.returncode != 0
        diags = [json.loads(line) for line in cr.stderr.splitlines() if line.strip().startswith("{")]
        assert diags, f"expected JSON diagnostic in stderr:\n{cr.stderr}"
        for d in diags:
            assert d["version"] == 1
            assert d["severity"] in ("error", "warning", "info")
            assert re.fullmatch(schema["properties"]["code"]["pattern"], d["code"])
            assert d["confidence"] in ("high", "medium", "low")
            assert d["retry"] is (d["severity"] == "error")
            assert isinstance(d["message"], str)
            check_span(d["primary"])
            for fx in d["fixes"]:
                assert fx["confidence"] in ("high", "medium", "low")
                for ed in fx["edits"]:
                    assert set(ed.keys()) == {"file", "start", "end", "new_text"}
                    check_pos(ed["start"])
                    check_pos(ed["end"])


def test_grammar_lark_and_gbnf(compiler: str) -> None:
    lr = run(compiler, "grammar", "--format", "lark")
    assert lr.returncode == 0, lr.stderr
    lark_text = (ROOT / "docs" / "grammar.lark").read_text(encoding="utf-8")
    assert lr.stdout == lark_text

    with tempfile.TemporaryDirectory() as td:
        out_path = Path(td) / "sweat.gbnf"
        gr = run(compiler, "grammar", "--format", "gbnf", "-o", str(out_path))
        assert gr.returncode == 0 and gr.stdout == "", gr.stderr
        gbnf = out_path.read_text(encoding="utf-8")

    rule_defs: dict[str, str] = {}
    first_rule = None
    for raw in gbnf.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            assert not line.startswith("//"), line
            continue
        assert " ::= " in line, line
        name, rhs = line.split(" ::= ", 1)
        assert re.fullmatch(r"[a-zA-Z0-9-]+", name), name
        if first_rule is None:
            first_rule = name
        assert name not in rule_defs, name
        rule_defs[name] = rhs

    assert first_rule == "root", first_rule
    lark_defs = [
        line.split(":", 1)[0].strip()
        for line in lark_text.splitlines()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*:", line)
    ]
    assert len(rule_defs) == len(lark_defs), (len(rule_defs), len(lark_defs))
    assert '""' in rule_defs["closure-head"]


def test_context_cmd(compiler: str) -> None:
    r1 = run(compiler, "context", "E0801", "--json", "--budget", "300")
    assert r1.returncode == 0, r1.stderr
    d1 = json.loads(r1.stdout)
    assert d1["budget_tokens"] == 300
    assert d1["token_estimate"] == math.ceil(len(r1.stdout.encode("utf-8")) / 4)
    assert d1["token_estimate"] <= 300
    assert any(s["kind"] == "diagnostics" and s["title"] == "E0801" for s in d1["sections"])

    r2 = run(compiler, "context", "std.caps", "--json", "--budget", "500")
    assert r2.returncode == 0, r2.stderr
    d2 = json.loads(r2.stdout)
    assert d2["token_estimate"] == math.ceil(len(r2.stdout.encode("utf-8")) / 4) <= 500
    assert any(s["kind"] == "stdlib" and s["title"] == "std.caps" for s in d2["sections"])

    r3 = run(compiler, "context", "tools/agent-dict/src", "--budget", "150")
    assert r3.returncode == 0, r3.stderr
    assert math.ceil(len(r3.stdout.encode("utf-8")) / 4) <= 150
    assert "ceil(bytes/4)" in r3.stdout

    assert run(compiler, "context", "--budget", "0").returncode == 2
    assert run(compiler, "grammar", "--format", "invalid").returncode == 2


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    test_grammar_json_schema_and_diag(compiler)
    test_grammar_lark_and_gbnf(compiler)
    test_context_cmd(compiler)
    print("PASS: test_agent_diag_tools.py")


if __name__ == "__main__":
    main()
