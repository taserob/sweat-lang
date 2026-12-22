#!/usr/bin/env python3
"""Check editor positions around multibyte text and mixed line endings."""
import argparse
import json
from pathlib import Path
import tempfile

import test_tooling_lsp as lsp


def exercise(path, encoding):
    source = ("module main\r\n"
              "/* 🙂漢é */ fn count(x: Int) -> Int { x }\n"
              "fn main() {\r\n"
              "  /* 🙂é */ let a = count(1)\n"
              "  /* 漢🙂 */ assert count(a) == 1\r\n"
              "}\n")
    path.write_bytes(source.encode())
    uri = path.as_uri()
    doc = {"uri": uri}

    def position(line, prefix):
        column = len(prefix.encode()) if encoding == "utf-8" else len(prefix.encode("utf-16-le")) // 2
        return {"line": line, "character": column}

    def span(text, line, word):
        prefix = text.splitlines()[line].split(word)[0]
        return {"start": position(line, prefix), "end": position(line, prefix + word)}

    def request(i, method, **params):
        return {"jsonrpc": "2.0", "id": i, "method": "textDocument/" + method,
                "params": {"textDocument": doc, **params}}

    caps = {"textDocument": {"rename": {"prepareSupport": True}}}
    if encoding == "utf-8":
        caps["general"] = {"positionEncodings": [encoding]}
    edited = source.replace("🙂é", "é🙂🙂")
    bad = ("module main\r\nfn inc(inout v: Int) { v += 1 }\n"
           "fn main() {\r\n  var x = 10; var other = 11\n  /* 🙂é */ inc(x); inc(other)\r\n}\n")
    past_eol = {"line": 0, "character": 999}
    left, right = (span(bad, 4, name) for name in ("x", "other"))
    inside = {**right["start"], "character": right["start"]["character"] + 2}
    # A client can put stale diagnostics first, including a related file's URI.
    stale = {"range": left, "message": "old", "relatedInformation": [
        {"location": {"uri": path.with_name("other.swt").as_uri(), "range": left}, "message": "old note"}]}
    ranges = [span(edited, i, "count") for i in (1, 3, 4)]
    pos = ranges[1]["start"]
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": caps}},
        {"jsonrpc": "2.0", "method": "textDocument/didOpen",
         "params": {"textDocument": {**doc, "text": source, "version": 1}}},
        {"jsonrpc": "2.0", "method": "textDocument/didChange",
         "params": {"textDocument": {**doc, "version": 2}, "contentChanges": [
             # Oversized columns must stay before both bytes of the CRLF.
             {"range": {"start": past_eol, "end": past_eol}, "text": " // note"},
             {"range": span(source, 3, "🙂é"), "text": "é🙂🙂"},
         ]}},
        request(2, "prepareRename", position=pos),
        request(3, "rename", position=ranges[0]["end"], newName="score"),
        request(4, "definition", position=ranges[2]["start"]),
        request(5, "references", position=pos, context={"includeDeclaration": True}),
        request(6, "documentHighlight", position=pos),
        request(7, "documentSymbol"),
        request(10, "semanticTokens/full"),
        request(8, "signatureHelp", position=position(3, edited.splitlines()[3].split("1")[0])),
        {"jsonrpc": "2.0", "method": "textDocument/didChange",
         "params": {"textDocument": {**doc, "version": 3}, "contentChanges": [{"text": bad}]}},
        request(9, "codeAction", range=left, context={"diagnostics": []}),
        {"jsonrpc": "2.0", "id": 11, "method": "textDocument/codeAction",
         "params": {"context": {"diagnostics": [stale], "only": ["source", "quickfix"]},
                    "range": right, "textDocument": doc}},
        request(12, "codeAction", range=right, context={"diagnostics": [], "only": ["source.organizeImports"]}),
        request(13, "codeAction", range=right, context={"diagnostics": [], "only": []}),
        request(14, "codeAction", range=right, context={"diagnostics": [], "only": [""]}),
    ]
    # Nonempty ranges exclude the end. A caret on or inside a token selects it.
    boundaries = [
        (right["start"], right["start"], [right]),
        (inside, inside, [right]),
        (right["end"], right["end"], []),
        (left["end"], right["start"], []),
        (position(3, ""), position(4, ""), []),
        (position(4, ""), position(5, ""), [left, right]),
        (inside, position(5, ""), [right]),
        (left["end"], left["start"], []),
    ]
    messages.extend(request(i, "codeAction", range={"start": start, "end": end}, context={"diagnostics": []})
                    for i, (start, end, _) in enumerate(boundaries, 20))
    process, responses = lsp.lsp_run(messages)
    assert process.returncode == 0, process.stderr
    results = {m["id"]: m["result"] for m in responses if "id" in m}
    assert results[1]["capabilities"]["positionEncoding"] == encoding
    assert results[2] == {"range": ranges[1], "placeholder": "count"}, results[2]
    assert results[3]["changes"][uri] == [{"range": r, "newText": "score"} for r in ranges], results[3]
    assert results[4] == {"uri": uri, "range": ranges[0]}, results[4]
    assert [r["range"] for r in results[5]] == ranges
    assert [r["range"] for r in results[6]] == ranges
    assert results[7][0]["selectionRange"] == ranges[0]
    assert results[8]["signatures"][0]["label"].startswith("fn count"), results[8]
    tokens = results[10]["data"]
    line = column = 0
    starts = set()
    for i in range(0, len(tokens), 5):
        delta_line, delta_column, length, _, _ = tokens[i:i + 5]
        line += delta_line
        column = delta_column if delta_line else column + delta_column
        starts.add((line, column, length))
    for r in ranges:
        assert (r["start"]["line"], r["start"]["character"], len("count")) in starts
    issues = [d for m in responses if m.get("method") == "textDocument/publishDiagnostics"
              for d in m["params"]["diagnostics"] if d["code"] == "E1049"]
    assert [d["range"] for d in issues] == [left, right], issues
    for i, issue in zip((9, 11), issues):
        assert len(results[i]) == 1, results[i]
        action = results[i][0]
        assert action["diagnostics"] == [issue] and action["isPreferred"], action
        at = issue["range"]["start"]
        assert action["edit"]["changes"] == {uri: [
            {"newText": "inout ", "range": {"start": at, "end": at}}]}, action
    assert results[12] == [], results[12]
    assert results[13] == results[14] == results[11]
    for i, (_, _, expected) in enumerate(boundaries, 20):
        assert [a["diagnostics"][0]["range"] for a in results[i]] == expected, (i, results[i])
    print(f"LSP positions passed for {encoding}")


def call_hierarchy(path, encoding):
    source = """module main
fn tick() -> Int { 9 }
fn display() -> String {
  requires tick() > 0
  ensures old(tick()) == 9
  "🙂 score={tick()}"
}
fn main() { assert tick() == 9 }
"""
    path.write_text(source)
    uri = path.as_uri()
    caps = {"general": {"positionEncodings": [encoding]}}

    def request(i, direction, name):
        return {"jsonrpc": "2.0", "id": i, "method": f"callHierarchy/{direction}Calls",
                "params": {"item": {"uri": uri, "name": name}}}

    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": caps}},
        {"jsonrpc": "2.0", "method": "textDocument/didOpen",
         "params": {"textDocument": {"uri": uri, "version": 1, "text": source}}},
        request(2, "incoming", "tick"), request(3, "outgoing", "display"),
        request(4, "outgoing", "tick"),
    ]
    process, responses = lsp.lsp_run(messages)
    assert process.returncode == 0, process.stderr
    results = {m["id"]: m["result"] for m in responses if "id" in m}
    expected = []
    for line in (3, 4, 5, 7):
        prefix = source.splitlines()[line].split("tick()")[0]
        col = len(prefix.encode()) if encoding == "utf-8" else len(prefix.encode("utf-16-le")) // 2
        expected.append([{"start": {"line": line, "character": col},
                          "end": {"line": line, "character": col + 6}}])
    assert [r["from"]["name"] for r in results[2]] == ["display"] * 3 + ["main"], results[2]
    assert [r["fromRanges"] for r in results[2]] == expected, results[2]
    assert [r["to"]["name"] for r in results[3]] == ["tick"] * 3, results[3]
    assert [r["fromRanges"] for r in results[3]] == expected[:3], results[3]
    assert results[4] == [], results[4]
    print(f"LSP call hierarchy passed for {encoding}")


def signature_effects(path):
    """Check one resolved declaration across all interactive displays."""
    params = ["ref xs: Pair[List[Int], Option[String]]", "inout n: Int", "f: fn(Int) drops(io) io -> Int"]
    effects = ["io", "fails Pair[Int, String]", "Ask[Box[Int]]", "Ask[Box[String]]"]
    signature = f"fn load({', '.join(params)}) {' '.join(effects)} -> List[Int]"
    source = f"""module display
struct Pair[A, B] {{ first: A, second: B }}
effect Ask[T] {{ fn ask() -> T }}
{signature} {{
  n = f((perform Ask[Box[Int]].ask()).get())
  let _ = perform Ask[Box[String]].ask()
  var out: List[Int] = List.empty()
  out.push(xs.first[0])
  out
}}
{signature.replace('fn load', 'fn relay')} {{
  load(xs, inout n, f)?
}}
fn main() {{}}
"""
    path.write_text(source)
    doc = {"uri": path.as_uri()}
    call = next(i for i, line in enumerate(source.splitlines()) if "  load(" in line)

    def request(i, method, prefix):
        return {"jsonrpc": "2.0", "id": i, "method": "textDocument/" + method,
                "params": {"textDocument": doc, "position": {"line": call, "character": len(prefix)}}}

    process, messages = lsp.lsp_run([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}},
        {"jsonrpc": "2.0", "method": "textDocument/didOpen",
         "params": {"textDocument": {**doc, "text": source, "version": 1}}},
        request(2, "hover", "  l"),
        request(3, "signatureHelp", "  load(xs, "),
    ])
    assert process.returncode == 0, process.stderr
    results = {m["id"]: m["result"] for m in messages if "id" in m}
    assert signature in results[2]["contents"]["value"], results[2]
    sig = results[3]["signatures"][0]
    assert sig["label"] == signature and [p["label"] for p in sig["parameters"]] == params, sig
    assert results[3]["activeParameter"] == sig["activeParameter"] == 1
    query = lsp.run_cmd([lsp.SWEAT, "query", "effect_set", path, "load"])
    assert query.returncode == 0, query.stderr
    assert json.loads(query.stdout)["functions"][0]["effects"] == effects, query.stdout
    inspect = lsp.run_cmd([lsp.SWEAT, "inspect", path, "--json"])
    assert inspect.returncode == 0, inspect.stderr
    assert json.loads(inspect.stdout)["modules"][0]["functions"][0]["signature"] == signature
    repl = lsp.run_cmd([lsp.SWEAT, "repl"], stdin_bytes=f":load {path}\n:doc load\n:quit\n".encode())
    assert repl.returncode == 0 and signature in repl.stdout.decode().splitlines(), repl
    print("LSP, query, inspect and REPL agree on resolved effects and parameter modes")


def signature_arguments(folder):
    """The active parameter should match what this call actually receives."""
    src = folder / "src"
    src.mkdir(parents=True)
    (folder / "sweat.json").write_text('{"name":"labels","version":"0.1.0","src":"src"}')
    (src / "factory.swt").write_text("""module labels.factory
pub fn combine(a: Int, b: Int) -> Int { a * 10 + b }
pub struct Pair[T] { pub x: T, pub y: T }
impl[T] Pair[T] {
  pub fn of(left: T, right: T) -> Pair[T] { Pair.[T](x: left, y: right) }
  pub fn first(ref self, pick: Int, add: Int) -> Int { pick * 10 + add }
}
""")
    path = src / "main.swt"
    doc = {"uri": path.as_uri()}
    source = """module labels.main
use labels.factory (Pair as P, combine as imported)
use labels.factory as factory
enum Entry { pair(n: Int, ok: Bool)
  bytes(U8, I16)
}
struct Value { n: Int }
trait Read { fn read(ref self, extra: Int) -> Int }
impl Read for Value { fn read(ref self, extra: Int) -> Int { self.n + extra } }
fn of(unrelated: Int) -> Int { unrelated }
fn pair(unrelated: Int) -> Int { unrelated }
fn combine(left: Int, right: Int) -> Int { left + right }
fn pick[T](arg: T, other: T) -> T { arg }
fn main() {
  let p = P.of(right: 1, left: 2)
  assert p.x == 1 && p.y == 2
  assert p.first(add: 3, pick: 4) == 34
  assert P.[Int].of(1, right: 2).y == 2
  assert P.[Int](y: 5, x: 6).x == 6
  let _ = Entry.pair(/* named */ ok: true, n: 4)
  let _ = Entry.bytes(1u8, 2i16)
  assert pick.[Int](7, other: 8) == 7
  assert imported(b: 1, a: 2) == 12
  assert factory.combine(combine(2, 3), 6) == 56
  let v = Value(n: 3)
  assert Read.read(v, extra: 8) == 11
  let combine = fn(n: Int) n + 1
  assert combine(9) == 10
}
"""
    path.write_text(source)
    run = lsp.run_cmd([lsp.SWEAT, "run", folder, "--no-cache"])
    assert run.returncode == 0, run.stderr
    messages = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}},
                {"jsonrpc": "2.0", "method": "textDocument/didOpen",
                 "params": {"textDocument": {**doc, "text": source, "version": 1}}}]
    expected = {}

    def expect(text, prefix, signature, active):
        number = len(expected) + 2
        expected[number] = (signature, active)
        before = text[:text.index(prefix) + len(prefix)]
        position = {"line": before.count("\n"), "character": len(before.rsplit("\n", 1)[-1])}
        messages.append({"jsonrpc": "2.0", "id": number, "method": "textDocument/signatureHelp",
                         "params": {"textDocument": doc, "position": position}})

    static = "fn of(left: Int, right: Int) -> Pair[Int]"
    expect(source, "P.of(right: ", static, 0)
    expect(source, "P.[Int].of(1, right: ", static, 1)
    expect(source, "p.first(add: ", "fn first(pick: Int, add: Int) -> Int", 0)
    expect(source, "P.[Int](y: ", "Pair[Int](x: Int, y: Int)", 1)
    expect(source, "Entry.pair(/* named */ ok: ", "Entry.pair(n: Int, ok: Bool)", 1)
    expect(source, "Entry.bytes(1u8, ", "Entry.bytes(U8, I16)", 1)
    expect(source, "pick.[Int](7, other: ", "fn pick(arg: Int, other: Int) -> Int", 1)
    expect(source, "imported(b: ", "fn combine(a: Int, b: Int) -> Int", 0)
    expect(source, "factory.combine(combine(2, 3), ", "fn combine(a: Int, b: Int) -> Int", 1)
    expect(source, "Read.read(v, extra: ", "fn read(ref self: Value, extra: Int) -> Int", 1)
    expect(source, "assert combine(", "fn(Int) -> Int", 0)

    partial = source.split("  let p =")[0] + "  let p = P.of(\n}\n"
    messages.append({"jsonrpc": "2.0", "method": "textDocument/didChange",
                     "params": {"textDocument": {**doc, "version": 2}, "contentChanges": [{"text": partial}]}})
    expect(partial, "P.of(", "fn of(left: T, right: T) -> Pair[T]", 0)
    process, replies = lsp.lsp_run(messages)
    assert process.returncode == 0, process.stderr
    results = {m["id"]: m["result"] for m in replies if "id" in m}
    for number, (label, active) in expected.items():
        result = results[number]
        assert result, (number, label)
        signature = result["signatures"][0]
        assert signature["label"] == label, (signature, label)
        assert result["activeParameter"] == signature["activeParameter"] == active
        params = [entry["label"] for entry in signature["parameters"]]
        assert ", ".join(params) == label.split("(")[1].split(")")[0] and active < len(params), signature

    for call in ("P.of(1)", "p.first(1)", "Read.read(v)", "imported(1)"):
        path.write_text(source.replace("  let combine =", f"  let _ = {call}\n  let combine ="))
        reply = lsp.run_cmd([lsp.SWEAT, "check", folder, "--no-cache", "--json"])
        errors = [json.loads(line) for line in reply.stderr.splitlines()]
        assert reply.returncode == 1 and len(errors) == 1, reply
        assert errors[0]["code"] == "E0601" and "expected 2, got 1" in errors[0]["message"], errors
    print("LSP signature help agrees with function positions and constructor fields")


def nested_callback_effects(path):
    # Aliases can expand beyond the lexical bracket limit. Nested effects must
    # carry the display depth without changing the program's reflected name.
    lines = ["module deep", "use std.io (println)", "effect Ask[T] { fn ask() -> T }", "type Step0 = Int"]
    for i in range(1, 87):
        lines.append(f"type Step{i} = fn() Ask[fn() Ask[fn() Ask[Step{i - 1}] -> Int] -> Int] -> Int")
    lines.extend(["fn probe() Ask[Step86] -> Unit { let _ = perform Ask[Step86].ask() }",
                  "fn main() io { println(@type_name(Step86)) }"])
    path.write_text("\n".join(lines) + "\n")
    reply = lsp.run_cmd([lsp.SWEAT, "query", "effect_set", path, "probe"])
    assert reply.returncode == 0, reply.stderr
    label = json.loads(reply.stdout)["functions"][0]["effects"][0]
    assert label.count("fn()") == 256 and "Ask[...]" in label, label
    reflected = lsp.run_cmd([lsp.SWEAT, "run", path, "--no-cache"])
    assert reflected.returncode == 0, reflected.stderr
    assert reflected.stdout.strip() == "fn() Ask[" * 258 + "Int" + "] -> Int" * 258


def switch_documents(root):
    """A cache refill can reuse every byte of the previous project arena."""
    def source(name):
        return f"module probe\nfn {name}() -> Int {{ 1 }}\nfn main() {{ assert {name}() == 1 }}\n"

    def hover(i, uri):
        return {"jsonrpc": "2.0", "id": i, "method": "textDocument/hover",
                "params": {"textDocument": {"uri": uri}, "position": {"line": 2, "character": 20}}}

    files = [root / d / "probe.swt" for d in ("first", "other file")]
    for path, name in zip(files, ("alpha", "bravo")):
        path.parent.mkdir()
        path.write_text(source(name))
    a, b = [path.as_uri() for path in files]
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}},
        hover(2, a), hover(3, b), hover(4, a),
        {"jsonrpc": "2.0", "method": "textDocument/didOpen",
         "params": {"textDocument": {"uri": a, "version": 1, "text": source("delta")}}},
        hover(5, a), hover(6, b), hover(7, a),
        {"jsonrpc": "2.0", "method": "workspace/didChangeWatchedFiles",
         "params": {"changes": [{"uri": b, "type": 2}]}},
        hover(8, a),
        {"jsonrpc": "2.0", "method": "textDocument/didClose", "params": {"textDocument": {"uri": a}}},
        hover(9, a),
    ]
    process, messages = lsp.lsp_run(messages)
    assert process.returncode == 0, process.stderr
    results = {m["id"]: m["result"] for m in messages if "id" in m}
    for i, name in enumerate(("alpha", "bravo", "alpha", "delta", "bravo", "delta", "delta", "alpha"), 2):
        assert f"fn {name}(" in results[i]["contents"]["value"], (i, results[i])
    print("LSP project reuse, document switching and invalidation passed")


def large_package():
    # A small document in the compiler package still needs the whole project's
    # symbol table. This used to exhaust the LSP's 256 MiB project arena.
    path = Path(__file__).resolve().parents[1] / "compiler/src/mem.swt"
    uri = path.as_uri()
    text = path.read_text()
    line, col = next((i, s.index("bbuf_new")) for i, s in enumerate(text.splitlines())
                     if "fn bbuf_new(" in s)
    process, messages = lsp.lsp_run([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}},
        {"jsonrpc": "2.0", "method": "textDocument/didOpen",
         "params": {"textDocument": {"uri": uri, "version": 1, "text": text}}},
        {"jsonrpc": "2.0", "id": 2, "method": "textDocument/hover",
         "params": {"textDocument": {"uri": uri}, "position": {"line": line, "character": col}}},
    ])
    assert process.returncode == 0, process.stderr
    assert any(m.get("method") == "textDocument/publishDiagnostics" and m["params"]["uri"] == uri
               for m in messages)
    result = next(m["result"] for m in messages if m.get("id") == 2)
    assert "fn bbuf_new(" in result["contents"]["value"], result
    print("LSP diagnostics and hover in the compiler package passed")


def local_rename_conflicts(path):
    """Local renames reject shadowing bindings but keep disjoint scopes usable."""
    source = """module rename_scope
fn first() -> Int {
  let x = 10
  x
}
fn second() -> Int {
  let other = 20
  other
}
fn same_scope() -> Int {
  var x = 1
  var other = 2
  x + other
}
fn sibling_scopes() -> Int {
  var total = 0
  if true {
    let x = 1
    total += x
  }
  if true {
    let other = 2
    total += other
  }
  total
}
fn closure_capture() -> Int {
  var x = 1
  var other = 2
  let f = fn() -> Int { x + other }
  f()
}
fn closure_local() -> Int {
  var x = 10
  let f = fn() -> Int {
    var other = 20
    x + other
  }
  f()
}
fn params(x: Int, other: Int) -> Int { x + other }
fn helper() -> Int { 7 }
fn shadows_module() -> Int {
  var other = 1
  other + helper()
}
fn main() {
  assert first() + second() == 30
  assert same_scope() == 3
  assert sibling_scopes() == 3
  assert closure_capture() == 3
  assert closure_local() == 30
  assert params(1, 2) == 3
  assert shadows_module() == 8
}
"""
    path.write_text(source)
    run = lsp.run_cmd([lsp.SWEAT, "run", path, "--no-cache"])
    assert run.returncode == 0, run.stderr
    uri = path.as_uri()
    doc = {"uri": uri}
    lines = source.splitlines()

    def position(fn, snippet, word):
        begin = next(i for i, line in enumerate(lines) if f"fn {fn}(" in line)
        for i in range(begin, len(lines)):
            if snippet in lines[i]:
                return {"line": i, "character": lines[i].index(word)}
        raise AssertionError((fn, snippet, word))

    def fn_bounds(fn):
        start = next(i for i, line in enumerate(lines) if line.startswith(f"fn {fn}("))
        end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("fn ")), len(lines))
        return start, end

    cases = [
        ("same_other_to_x", position("same_scope", "var other = 2", "other"), "x", False, "same_scope"),
        ("same_x_to_other", position("same_scope", "var x = 1", "x"), "other", False, "same_scope"),
        ("same_name", position("same_scope", "var x = 1", "x"), "x", True, "same_scope"),
        ("first_x_to_other", position("first", "let x = 10", "x"), "other", True, "first"),
        ("second_other_to_x", position("second", "let other = 20", "other"), "x", True, "second"),
        ("sibling_other_to_x", position("sibling_scopes", "let other = 2", "other"), "x", True, "sibling_scopes"),
        ("sibling_x_to_other", position("sibling_scopes", "let x = 1", "x"), "other", True, "sibling_scopes"),
        ("capture_other_to_x", position("closure_capture", "var other = 2", "other"), "x", False, "closure_capture"),
        ("capture_x_to_other", position("closure_capture", "var x = 1", "x"), "other", False, "closure_capture"),
        ("capture_local_other_to_x", position("closure_local", "var other = 20", "other"), "x", False, "closure_local"),
        ("capture_local_x_to_other", position("closure_local", "var x = 10", "x"), "other", False, "closure_local"),
        ("param_other_to_x", position("params", "fn params", "other"), "x", False, "params"),
        ("param_x_to_other", position("params", "fn params", "x"), "other", False, "params"),
        ("module_helper_to_other", position("shadows_module", "var other = 1", "other"), "helper", False, "shadows_module"),
    ]
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}},
        {"jsonrpc": "2.0", "method": "textDocument/didOpen",
         "params": {"textDocument": {**doc, "text": source, "version": 1}}},
    ]
    for i, (_, pos, new_name, _, _) in enumerate(cases, 2):
        messages.append({"jsonrpc": "2.0", "id": i, "method": "textDocument/rename",
                         "params": {"textDocument": doc, "position": pos, "newName": new_name}})
    messages += [
        {"jsonrpc": "2.0", "id": 99, "method": "shutdown", "params": None},
        {"jsonrpc": "2.0", "method": "exit"},
    ]
    process, replies = lsp.lsp_run(messages)
    assert process.returncode == 0, process.stderr
    results = {m["id"]: m for m in replies if "id" in m}
    for i, (label, pos, new_name, allowed, fn) in enumerate(cases, 2):
        reply = results[i]
        query = lsp.run_cmd([lsp.SWEAT, "query", "rename", str(path),
                             json.dumps({"line": pos["line"], "character": pos["character"],
                                         "new_name": new_name})])
        if not allowed:
            assert "error" in reply and "result" not in reply, (label, reply)
            assert query.returncode == 2 and "shadow" in query.stderr, (label, query.returncode, query.stderr)
            assert reply["error"]["message"] == query.stderr, (label, reply, query.stderr)
            continue
        assert query.returncode == 0, (label, query.stderr)
        result = reply.get("result")
        assert result is not None and json.loads(query.stdout) == result, (label, reply, query.stdout)
        edits = result["changes"][uri]
        assert edits and all(edit["newText"] == new_name for edit in edits), (label, edits)
        start, end = fn_bounds(fn)
        assert all(start <= edit["range"]["start"]["line"] < end for edit in edits), (label, edits)
        if fn == "sibling_scopes":
            excluded = position(fn, f"let {new_name} =", new_name)["line"]
            assert all(edit["range"]["start"]["line"] != excluded for edit in edits), (label, edits)
    assert path.read_text() == source
    print("LSP and query local rename conflict checks passed")


def stale_positions(path):
    """Stale lines, EOF and an empty final line must not resolve a symbol."""
    path.parent.mkdir(parents=True, exist_ok=True)
    trailing = "module main\nfn twice(n: Int) -> Int { n + n }\n// twice\n"
    path.write_text(trailing)
    doc = {"uri": path.as_uri()}

    def request(i, method, position, **extra):
        return {"jsonrpc": "2.0", "id": i, "method": "textDocument/" + method,
                "params": {"textDocument": doc, "position": position, **extra}}

    empty = {"line": 3, "character": 0}
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}},
        {"jsonrpc": "2.0", "method": "textDocument/didOpen",
         "params": {"textDocument": {**doc, "version": 1, "text": trailing}}},
        request(2, "prepareRename", empty),
        request(3, "hover", empty),
        request(4, "definition", empty),
        request(5, "references", empty, context={"includeDeclaration": True}),
        request(6, "rename", empty, newName="renamed"),
    ]
    process, responses = lsp.lsp_run(messages)
    assert process.returncode == 0, process.stderr
    results = {m["id"]: m.get("result") for m in responses if "id" in m}
    for i in (2, 3, 4, 6):
        assert results[i] is None, (i, results[i])
    assert results[5] == [], results[5]

    eof_source = "module main\nfn twice(n: Int) -> Int { n + n }"
    eof_line = eof_source.splitlines()[1]
    invalid = [
        {"line": 99, "character": 0},
        {"line": 1, "character": len(eof_line)},
        {"line": 1, "character": len(eof_line) + 5},
    ]
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}},
        {"jsonrpc": "2.0", "method": "textDocument/didOpen",
         "params": {"textDocument": {**doc, "version": 1, "text": eof_source}}},
    ]
    next_id = 2
    for position in invalid:
        messages += [
            request(next_id, "hover", position),
            request(next_id + 1, "definition", position),
            request(next_id + 2, "references", position, context={"includeDeclaration": True}),
            request(next_id + 3, "rename", position, newName="renamed"),
        ]
        next_id += 4
    messages.append(request(next_id, "prepareRename", {"line": 1, "character": 8}))
    process, responses = lsp.lsp_run(messages)
    assert process.returncode == 0, process.stderr
    results = {m["id"]: m.get("result") for m in responses if "id" in m}
    next_id = 2
    for _ in invalid:
        assert results[next_id] is None and results[next_id + 1] is None, (next_id, results)
        assert results[next_id + 2] == [] and results[next_id + 3] is None, (next_id, results)
        next_id += 4
    assert results[next_id] == {
        "range": {"start": {"line": 1, "character": 3},
                  "end": {"line": 1, "character": 8}},
        "placeholder": "twice"}, results[next_id]
    print("LSP stale, EOF and empty-final-line positions passed")


def cli_relative_paths(root):
    pkg = root / "relpkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text('{"name":"relpkg","version":"0.1.0","src":"src"}')
    lib = "module relpkg\npub fn inc(x: Int) -> Int { x + 1 }\n"
    main = "module relpkg.main\nuse relpkg (inc)\nfn main() { assert inc(1) == 2 }\n"
    (pkg / "src" / "lib.swt").write_text(lib)
    (pkg / "src" / "main.swt").write_text(main)
    column = main.splitlines()[2].index("inc")
    options = json.dumps({"line": 2, "character": column})
    expected = {(pkg / "src" / "lib.swt").as_uri(), (pkg / "src" / "main.swt").as_uri()}
    exe = str(Path(lsp.SWEAT).resolve())
    for cwd, target in ((pkg, "src/main.swt"), (pkg / "src", "main.swt")):
        proc = lsp.run_cmd([exe, "query", "references", target, options], cwd=cwd)
        assert proc.returncode == 0, proc.stderr
        refs = json.loads(proc.stdout)
        assert len(refs) == 3 and {ref["uri"] for ref in refs} == expected, refs
    print("CLI relative package query paths passed")


def escaped_workspace_uri(root):
    pkg = root / "ws ünicode #1%"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text('{"name":"wsuni","version":"0.1.0","src":"src"}')
    lib = "module wsuni\npub fn score(x: Int) -> Int { x }\n"
    main = "module wsuni.main\nuse wsuni (score)\nfn main() { assert score(1) == 1 }\n"
    (pkg / "src" / "lib.swt").write_text(lib)
    (pkg / "src" / "main.swt").write_text(main)
    uri = (pkg / "src" / "main.swt").as_uri()
    doc = {"uri": uri}
    position = {"line": 2, "character": main.splitlines()[2].index("score")}
    process, responses = lsp.lsp_run([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"capabilities": {}, "rootUri": pkg.as_uri()}},
        {"jsonrpc": "2.0", "method": "textDocument/didOpen",
         "params": {"textDocument": {**doc, "version": 1, "text": main}}},
        {"jsonrpc": "2.0", "id": 2, "method": "textDocument/references",
         "params": {"textDocument": doc, "position": position,
                    "context": {"includeDeclaration": True}}},
        {"jsonrpc": "2.0", "id": 3, "method": "textDocument/rename",
         "params": {"textDocument": doc, "position": position, "newName": "total"}},
    ])
    assert process.returncode == 0, process.stderr
    results = {m["id"]: m.get("result") for m in responses if "id" in m}
    expected = {(pkg / "src" / "lib.swt").as_uri(), uri}
    assert {ref["uri"] for ref in results[2]} == expected, results[2]
    assert set(results[3]["changes"]) == expected, results[3]
    print("LSP workspace URI escaping for non-ASCII and reserved bytes passed")


def subscript_positions(path, encoding):
    source = """module demo
struct Row { values: [Int; 2] }
impl Row { fn index(ref self, i: Int) -> Int { self.values[i] } }
struct Grid { row: Row }
impl Grid { fn index(ref self, i: Int) -> Row { self.row } }
fn main() {
  let index = Grid(row: Row(values: [10, 20]))
  let i = 1
  let x = (index /* 🙂 [ */ [i])[0]
  let y = index.index(1)[
    i
  ]
}
"""
    path.write_text(source)
    uri = path.as_uri()
    doc = {"uri": uri}
    caps = {"general": {"positionEncodings": [encoding]}}
    setup = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": caps}},
        {"jsonrpc": "2.0", "method": "textDocument/didOpen",
         "params": {"textDocument": {**doc, "text": source, "version": 1}}},
    ]

    def span(line, needle, offset=0, length=None):
        text = source.splitlines()[line]
        prefix = text[:text.index(needle) + offset]
        col = len(prefix.encode()) if encoding == "utf-8" else len(prefix.encode("utf-16-le")) // 2
        return {"start": {"line": line, "character": col},
                "end": {"line": line, "character": col + (length or len(needle))}}

    def request(i, method, where, **extra):
        return {"jsonrpc": "2.0", "id": i, "method": "textDocument/" + method,
                "params": {"textDocument": doc, "position": where["start"], **extra}}

    row, grid = span(2, "index"), span(4, "index")
    key, sub = span(8, "[i]"), span(8, "[0]")
    direct = span(9, ".index", 1, 5)
    proc, replies = lsp.lsp_run(setup + [
        request(2, "references", key, context={"includeDeclaration": True}),
        request(3, "documentHighlight", span(11, "]")),
        request(4, "definition", span(8, "[i]", 2)),
        request(5, "definition", sub),
        request(6, "hover", span(8, "[i]", 1)),
        request(7, "hover", span(8, "index")),
        request(8, "prepareRename", grid),
        request(9, "rename", direct, newName="at"),
        request(10, "rename", span(8, "index"), newName="table"),
        request(11, "prepareCallHierarchy", key),
    ])
    assert proc.returncode == 0, proc.stderr
    results = {r["id"]: r.get("result") for r in replies if "id" in r}
    assert results[2] == [{"uri": uri, "range": s} for s in (grid, key, direct)], results[2]
    assert [r["range"] for r in results[3]] == [row, sub, span(9, "[")], results[3]
    assert results[4] == {"uri": uri, "range": grid}, results[4]
    assert results[5] == {"uri": uri, "range": row}, results[5]
    assert "let i: Int" in results[6]["contents"]["value"], results[6]
    assert "let index: Grid" in results[7]["contents"]["value"], results[7]
    assert results[8] is None, results[8]
    err = next(r["error"] for r in replies if r.get("id") == 9)
    assert "used with subscript syntax" in err["message"], err
    assert results[10]["changes"][uri] == [
        {"range": span(line, "index"), "newText": "table"} for line in (6, 8, 9)
    ], results[10]
    proc, replies = lsp.lsp_run(setup + [
        {"jsonrpc": "2.0", "id": 2, "method": "callHierarchy/incomingCalls",
         "params": {"item": results[11][0]}},
    ])
    assert proc.returncode == 0, proc.stderr
    calls = next(r["result"] for r in replies if r.get("id") == 2)
    assert [r["fromRanges"] for r in calls] == [[key], [span(9, "index.index(1)")]], calls
    print(f"LSP read-only subscript positions passed for {encoding}")


def encoding_negotiation():
    def initialize_encoding(params):
        process, responses = lsp.lsp_run([
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params}])
        assert process.returncode == 0, process.stderr
        return responses[0]["result"]["capabilities"]["positionEncoding"]

    assert initialize_encoding({
        "capabilities": {"general": {"positionEncodings": ["utf-16"]}},
        "workspaceFolders": [{"uri": "file:///tmp/example", "name": "utf-8"}],
    }) == "utf-16"
    assert initialize_encoding({
        "capabilities": {"general": {"positionEncodings": ["utf-16", "utf-8"]}}}) == "utf-16"
    assert initialize_encoding({
        "capabilities": {"general": {"positionEncodings": ["utf-8", "utf-16"]}}}) == "utf-8"
    assert initialize_encoding({
        "capabilities": {"general": {"positionEncodings": ["utf-32", "utf-8"]}}}) == "utf-8"
    assert initialize_encoding({"capabilities": {}}) == "utf-16"
    raw = ('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":'
           '{"general":{"position\\u0045ncodings":["utf\\u002d8"]}}}}')
    body = raw.encode("utf-8")
    proc = lsp.run_cmd([lsp.SWEAT, "lsp"],
                       stdin_bytes=f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
    assert proc.returncode == 0, proc.stderr
    sep = proc.stdout.index(b"\r\n\r\n")
    header = proc.stdout[:sep].decode("ascii")
    length = int(next(line.split(":", 1)[1] for line in header.splitlines()
                      if line.lower().startswith("content-length:")))
    reply = json.loads(proc.stdout[sep + 4:sep + 4 + length].decode("utf-8"))
    assert reply["result"]["capabilities"]["positionEncoding"] == "utf-8", reply
    print("LSP ordered position encoding negotiation passed")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=lsp.DEFAULT_SWEAT)
    lsp.SWEAT = ap.parse_args().compiler
    with tempfile.TemporaryDirectory() as td:
        for encoding in ("utf-16", "utf-8"):
            exercise(Path(td) / "main.swt", encoding)
            call_hierarchy(Path(td) / "main.swt", encoding)
            subscript_positions(Path(td) / "index.swt", encoding)
        signature_effects(Path(td) / "main.swt")
        signature_arguments(Path(td) / "labels")
        nested_callback_effects(Path(td) / "main.swt")
        switch_documents(Path(td))
        large_package()
        local_rename_conflicts(Path(td) / "rename.swt")
        stale_positions(Path(td) / "stale" / "main.swt")
        cli_relative_paths(Path(td))
        escaped_workspace_uri(Path(td))
        encoding_negotiation()


if __name__ == "__main__":
    main()
