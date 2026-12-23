#!/usr/bin/env python3
"""Independent wire oracle for the sweat_ui.wayland_text_input binding.

Everything the oracle expects is derived at runtime from the installed
protocol XML (opcodes = v1 element order, argument order/types from the XML
arg elements). Message bytes are packed here with plain struct calls; a
generated Sweat program then encodes with the binding and compares bytes,
and decodes oracle-built event payloads. If the binding diverges from the
XML in opcode, argument order, or framing, this fails.

Usage: python3 -B tests/test_ui_wayland_wire.py [--compiler build/sweat-stage2]
           [--xml /usr/share/wayland-protocols/unstable/text-input/text-input-unstable-v3.xml]
Run from the repository root.
"""

import argparse
import json
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages" / "sweat-ui"
IFACE = "zwp_text_input_v3"
MANAGER = "zwp_text_input_manager_v3"


def v1_items(iface_el, kind):
    """Elements of `kind` visible at interface version 1, in document order."""
    out = []
    for el in iface_el.findall(kind):
        since = el.get("since")
        if since is not None and int(since) > 1:
            continue
        args = [
            (a.get("name"), a.get("type"), a.get("allow-null") == "true")
            for a in el.findall("arg")
        ]
        out.append((el.get("name"), args))
    return out


def pack_value(typ, nullable, value):
    if typ == "string":
        if value is None:
            assert nullable, "null string for non-nullable arg"
            return struct.pack("<I", 0)
        raw = value.encode("utf-8") + b"\0"
        pad = (-len(raw)) % 4
        return struct.pack("<I", len(raw)) + raw + b"\0" * pad
    if typ == "int":
        return struct.pack("<i", value)
    if typ in ("uint", "object", "new_id"):
        return struct.pack("<I", value)
    if typ == "array":
        raw = bytes(value)
        pad = (-len(raw)) % 4
        return struct.pack("<I", len(raw)) + raw + b"\0" * pad
    raise AssertionError(f"unsupported arg type {typ}")


def pack_message(oid, opcode, items, name, values):
    names = [n for n, _ in items]
    spec = dict(items)[name]
    payload = b"".join(
        pack_value(typ, nullable, values[arg])
        for arg, typ, nullable in spec
    )
    size = 8 + len(payload)
    header = struct.pack("<II", oid, opcode | (size << 16))
    # Sanity: opcode must be the v1 index derived from the XML.
    assert names.index(name) == opcode, (name, names)
    return header + payload, payload


def u_escape(s):
    return "".join(f"\\u{{{ord(c):X}}}" for c in s)


def byte_list(data):
    return ", ".join(str(b) for b in data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    parser.add_argument(
        "--xml",
        type=Path,
        default=Path("/usr/share/wayland-protocols/unstable/text-input/text-input-unstable-v3.xml"),
    )
    args = parser.parse_args()
    compiler = args.compiler.resolve()

    tree = ET.parse(args.xml)
    ifaces = {el.get("name"): el for el in tree.getroot().iter("interface")}
    ti3_req = v1_items(ifaces[IFACE], "request")
    ti3_evt = v1_items(ifaces[IFACE], "event")
    mgr_req = v1_items(ifaces[MANAGER], "request")
    print("v1 requests:", [n for n, _ in ti3_req])
    print("v1 events:  ", [n for n, _ in ti3_evt])
    print("v1 manager: ", [n for n, _ in mgr_req])
    # The XML itself is the oracle's ground truth for ordering facts the
    # binding must honor; fail loudly if the installed XML ever changes them.
    assert dict(ti3_req)["set_content_type"] == [
        ("hint", "uint", False),
        ("purpose", "uint", False),
    ]
    assert dict(ti3_evt)["preedit_string"] == [
        ("text", "string", True),
        ("cursor_begin", "int", False),
        ("cursor_end", "int", False),
    ]
    assert dict(ti3_evt)["enter"] == [("surface", "object", False)]
    assert "set_selection" not in dict(ti3_req)

    def opcode(items, name):
        return [n for n, _ in items].index(name)

    # --- request vectors: oracle bytes vs Sweat encoder output ---
    req_vectors = [
        ("ti3_encode_enable(9u32)", "enable", {}, 9),
        ("ti3_encode_disable(9u32)", "disable", {}, 9),
        ("ti3_encode_destroy(9u32)", "destroy", {}, 9),
        (
            'ti3_encode_set_surrounding_text(9u32, "ab\\u{306B}\\u{307B}", 5i32, 2i32)',
            "set_surrounding_text",
            {"text": "abにほ", "cursor": 5, "anchor": 2},
            9,
        ),
        (
            "ti3_encode_set_text_change_cause(9u32, 1u32)",
            "set_text_change_cause",
            {"cause": 1},
            9,
        ),
        (
            "ti3_encode_set_content_type(9u32, 192u32, 8u32)",
            "set_content_type",
            {"hint": 192, "purpose": 8},
            9,
        ),
        (
            "ti3_encode_set_cursor_rectangle(9u32, 10i32, 20i32, 200i32, 30i32)",
            "set_cursor_rectangle",
            {"x": 10, "y": 20, "width": 200, "height": 30},
            9,
        ),
        ("ti3_encode_commit(9u32)", "commit", {}, 9),
    ]
    mgr_vectors = [
        ("ti3_encode_manager_get_text_input(4u32, 9u32, 3u32)", "get_text_input", {"id": 9, "seat": 3}, 4),
        ("ti3_encode_manager_destroy(4u32)", "destroy", {}, 4),
    ]

    lines = [
        "module ti3_wire_oracle.main",
        "",
        "use std.wayland (WlMessage, WlHeader)",
        "use std.rt (to_u16)",
        "use sweat_ui.wayland_text_input (",
        "  ti3_encode_enable, ti3_encode_disable, ti3_encode_destroy,",
        "  ti3_encode_set_surrounding_text, ti3_encode_set_text_change_cause,",
        "  ti3_encode_set_content_type, ti3_encode_set_cursor_rectangle, ti3_encode_commit,",
        "  ti3_encode_manager_get_text_input, ti3_encode_manager_destroy,",
        "  ti3_decode_event, TextInputV3Event",
        ")",
        "",
        "fn check_bytes(label: String, got: Bytes, want: Bytes) -> Unit {",
        '  if got.len() != want.len() { panic("wire length mismatch: {label}") }',
        "  var i = 0usize",
        "  while i < got.len() {",
        '    if got[i] != want[i] { panic("wire mismatch: {label}") }',
        "    i += 1usize",
        "  }",
        "}",
        "",
        "fn main() io {",
    ]
    for expr, name, values, oid in req_vectors:
        wire, _ = pack_message(oid, opcode(ti3_req, name), ti3_req, name, values)
        lines.append(f'  let m_{name} = {expr} else panic("{name}")')
        lines.append(
            f'  check_bytes("{name}", m_{name}.encode() else panic("encode {name}"), Bytes.from([{byte_list(wire)}]))'
        )
    for expr, name, values, oid in mgr_vectors:
        wire, _ = pack_message(oid, opcode(mgr_req, name), mgr_req, name, values)
        lines.append(f'  let mm_{name} = {expr} else panic("manager {name}")')
        lines.append(
            f'  check_bytes("manager {name}", mm_{name}.encode() else panic("encode manager {name}"), Bytes.from([{byte_list(wire)}]))'
        )

    # --- event vectors: oracle payloads vs Sweat decoder ---
    def decode_block(label, name, values, body):
        _, payload = pack_message(9, opcode(ti3_evt, name), ti3_evt, name, values)
        op = opcode(ti3_evt, name)
        out = [
            f'  let msg_{label} = WlMessage(header: WlHeader(object_id: 9u32, opcode: {op}u16, size: to_u16({8 + len(payload)}usize)), payload: Bytes.from([{byte_list(payload)}]), fds: List.empty())',
            f'  match ti3_decode_event(ref msg_{label}, 9u32) {{',
            "    .some(ev) {",
            "      match ev {",
            *("        " + ln for ln in body),
            "      }",
            "    }",
            '    .none { panic("decode rejected ' + label + '") }',
            "  }",
        ]
        return out

    unreachable_arms = [
        ".enter(surface: _) { assert false }",
        ".leave(surface: _) { assert false }",
        ".preedit(text: _, cursor_begin: _, cursor_end: _) { assert false }",
        ".commit(text: _) { assert false }",
        ".delete_surrounding(before_bytes: _, after_bytes: _) { assert false }",
        ".done(serial: _) { assert false }",
    ]

    def with_others(keep_index, keep_arm):
        arms = list(unreachable_arms)
        arms[keep_index] = keep_arm
        return arms

    lines += decode_block(
        "enter", "enter", {"surface": 42},
        with_others(0, ".enter(surface: s) { assert s == 42u32 }"),
    )
    lines += decode_block(
        "leave", "leave", {"surface": 42},
        with_others(1, ".leave(surface: s) { assert s == 42u32 }"),
    )
    lines += decode_block(
        "preedit", "preedit_string",
        {"text": "にほ", "cursor_begin": 3, "cursor_end": 6},
        with_others(2, "\n".join([
            ".preedit(text: t, cursor_begin: b, cursor_end: e) {",
            "  assert b == 3i32 && e == 6i32",
            "  match t { .some(s) { assert s == \"\\u{306B}\\u{307B}\" } .none { assert false } }",
            "}",
        ])),
    )
    lines += decode_block(
        "preedit_null", "preedit_string",
        {"text": None, "cursor_begin": -1, "cursor_end": -1},
        with_others(2, "\n".join([
            ".preedit(text: t, cursor_begin: b, cursor_end: e) {",
            "  assert b == -1i32 && e == -1i32",
            "  match t { .some(_) { assert false } .none {} }",
            "}",
        ])),
    )
    lines += decode_block(
        "commit", "commit_string", {"text": "にほん"},
        with_others(3, "\n".join([
            ".commit(text: t) {",
            "  match t { .some(s) { assert s == \"\\u{306B}\\u{307B}\\u{3093}\" } .none { assert false } }",
            "}",
        ])),
    )
    lines += decode_block(
        "commit_null", "commit_string", {"text": None},
        with_others(3, "\n".join([
            ".commit(text: t) {",
            "  match t { .some(_) { assert false } .none {} }",
            "}",
        ])),
    )
    lines += decode_block(
        "delete", "delete_surrounding_text",
        {"before_length": 3, "after_length": 6},
        with_others(4, ".delete_surrounding(before_bytes: b, after_bytes: a) { assert b == 3usize && a == 6usize }"),
    )
    lines += decode_block(
        "done", "done", {"serial": 1},
        with_others(5, ".done(serial: s) { assert s == 1u32 }"),
    )
    lines.append('  print("TI3_ORACLE_OK")')
    lines.append("}")
    program = "\n".join(lines) + "\n"

    with tempfile.TemporaryDirectory(prefix="ti3-oracle-") as tmp:
        work = Path(tmp)
        (work / "src").mkdir()
        (work / "src" / "main.swt").write_text(program)
        (work / "sweat.json").write_text(json.dumps({
            "name": "ti3_wire_oracle",
            "dependencies": {"sweat_ui": {"path": str(PACKAGE)}},
        }))
        binary = work / "oracle"
        build = subprocess.run(
            [str(compiler), "build", str(work), "--no-cache", "--human", "-o", str(binary)],
            capture_output=True, text=True, timeout=120,
        )
        if build.returncode:
            print(build.stdout[-3000:])
            print(build.stderr[-3000:], file=sys.stderr)
            print("TI3_ORACLE_BUILD_FAILED", file=sys.stderr)
            return 1
        run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
        sys.stdout.write(run.stdout)
        sys.stderr.write(run.stderr)
        if run.returncode or "TI3_ORACLE_OK" not in run.stdout:
            print(f"TI3_ORACLE_FAILED rc={run.returncode}", file=sys.stderr)
            return 1
    print("TI3_ORACLE_CONFORMANCE_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
