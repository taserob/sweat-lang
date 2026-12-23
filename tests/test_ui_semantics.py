#!/usr/bin/env python3
"""Sweat UI semantics tests: typed snapshots, stable-key diff, audits.

Builds a consumer package against packages/sweat-ui, runs it natively and
under QEMU/AArch64 when available.
Python standard library only.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

CONSUMER = r'''
module sem_probe.main

use sweat_ui.color (Color)
use sweat_ui.element (Element, ElementStyle, ElementTree)
use sweat_ui.input (InputState)
use sweat_ui.layout (Rect)
use sweat_ui.semantics (snapshot_tree, diff_snapshots, diff_trees, audit_tree, audit_snapshot, audit_input,
  change_field_names, CHG_LABEL, CHG_BOUNDS, CHG_FOCUS,
  ISSUE_ZERO_KEY, ISSUE_DUPLICATE_KEY, ISSUE_MISSING_PARENT, ISSUE_PARENT_CYCLE, ISSUE_INVALID_BOUNDS,
  ISSUE_MISSING_LABEL, ISSUE_EMPTY_ROLE, ISSUE_INVALID_FOCUS, ISSUE_FOCUS_ORDER_UNKNOWN,
  ISSUE_FOCUS_ORDER_DUPLICATE, ISSUE_FOCUSABLE_NOT_IN_ORDER)

fn sty() -> ElementStyle {
  ElementStyle.new(Color.transparent(), Color.rgb(255u8, 255u8, 255u8))
}

fn el(key: U32, role: String, x: F64, y: F64, w: F64, h: F64, label: String) -> Element {
  Element.new(key, role, Rect.new(x, y, w, h), sty()).text(label)
}

fn valid_tree() -> ElementTree {
  var tree = ElementTree.new()
  assert tree.push(el(10u32, "group", 0.0, 0.0, 400.0, 300.0, "Root"))
  assert tree.push(el(11u32, "button", 10.0, 10.0, 100.0, 30.0, "Save").on_click(1u32).child_of(10u32))
  var editor = el(12u32, "textbox", 10.0, 50.0, 200.0, 30.0, "Name").child_of(10u32)
  editor.focusable = true
  assert tree.push(editor)
  assert tree.push(el(13u32, "text", 10.0, 90.0, 100.0, 20.0, "hint").child_of(11u32))
  tree
}

fn main() io {
  let tree = valid_tree()
  let snap = snapshot_tree(ref tree, 11u32)
  assert snap.len() == 4usize && snap.focused == 11u32
  var save_depth: I32 = -99i32
  var hint_depth: I32 = -99i32
  var save_role = ""
  var missing_found = true
  match snap.find(11u32) {
    .some(node) {
      save_depth = node.depth
      save_role = node.role_name()
    }
    .none {}
  }
  match snap.find(13u32) {
    .some(node) { hint_depth = node.depth }
    .none {}
  }
  match snap.find(99u32) {
    .some(_) { missing_found = true }
    .none { missing_found = false }
  }
  assert save_depth == 1i32 && hint_depth == 2i32 && save_role == "button" && !missing_found
  let kids = snap.children_of(10u32)
  assert kids.len() == 2usize && kids[0usize] == 11u32 && kids[1usize] == 12u32
  let focused = snap.focused_node()
  var focused_key = 0u32
  match focused {
    .some(node) { focused_key = node.key }
    .none {}
  }
  assert focused_key == 11u32
  let clean = audit_snapshot(ref snap)
  assert clean.valid() && clean.errors == 0u32 && clean.warnings == 0u32 && clean.focus_valid

  /* Diff: reorder 12/11, relabel+move 11, add 14, remove 13, focus 11 -> 12. */
  var newer = ElementTree.new()
  assert newer.push(el(10u32, "group", 0.0, 0.0, 400.0, 300.0, "Root"))
  var editor2 = el(12u32, "textbox", 10.0, 50.0, 200.0, 30.0, "Name").child_of(10u32)
  editor2.focusable = true
  assert newer.push(editor2)
  assert newer.push(el(11u32, "button", 20.0, 10.0, 100.0, 30.0, "Save now").on_click(1u32).child_of(10u32))
  assert newer.push(el(14u32, "button", 10.0, 120.0, 100.0, 30.0, "Cancel").on_click(2u32).child_of(10u32))
  let diff = diff_trees(ref tree, 11u32, ref newer, 12u32)
  assert diff.added.len() == 1usize && diff.added[0usize] == 14u32
  assert diff.removed.len() == 1usize && diff.removed[0usize] == 13u32
  assert diff.changed.len() == 2usize
  assert diff.changed[0usize].key == 12u32 && diff.changed[0usize].fields == CHG_FOCUS
  assert diff.changed[1usize].key == 11u32 && diff.changed[1usize].fields == CHG_LABEL + CHG_BOUNDS + CHG_FOCUS
  assert diff.moved.len() == 2usize && diff.moved[0usize] == 12u32 && diff.moved[1usize] == 11u32
  assert change_field_names(diff.changed[1usize].fields) == "label,bounds,focus,"
  let snap2 = snapshot_tree(ref newer, 12u32)
  let same = diff_snapshots(ref snap2, ref snap2)
  assert same.is_empty()

  /* One deliberately broken tree: bypass push() to inject bad identity. */
  var bad = ElementTree.new()
  bad.nodes.push(el(0u32, "button", 0.0, 0.0, 10.0, 10.0, "Zero"))
  bad.nodes.push(el(5u32, "text", 0.0, 0.0, 10.0, 10.0, "A"))
  bad.nodes.push(el(5u32, "text", 0.0, 12.0, 10.0, 10.0, "B"))
  bad.nodes.push(el(6u32, "text", 0.0, 24.0, 10.0, 10.0, "orphan").child_of(77u32))
  bad.nodes.push(el(7u32, "group", 0.0, 36.0, 10.0, 10.0, "seven").child_of(8u32))
  bad.nodes.push(el(8u32, "group", 0.0, 48.0, 10.0, 10.0, "eight").child_of(7u32))
  bad.nodes.push(el(9u32, "group", 0.0, 60.0, 10.0, 10.0, "self").child_of(9u32))
  bad.nodes.push(el(10u32, "text", 0.0, 72.0, -5.0, 10.0, "neg"))
  let inf = 1.0e308 * 10.0
  bad.nodes.push(el(11u32, "text", 0.0, 84.0, 10.0, inf, "inf"))
  bad.nodes.push(el(12u32, "button", 0.0, 96.0, 10.0, 10.0, "  ").on_click(3u32))
  bad.nodes.push(el(13u32, "", 0.0, 108.0, 10.0, 10.0, "norole"))
  var off = el(14u32, "button", 0.0, 120.0, 10.0, 10.0, "Off").on_click(4u32)
  off.disabled = true
  bad.nodes.push(off)
  let bad_snap = snapshot_tree(ref bad, 14u32)
  var cycle_depth: I32 = 0i32
  match bad_snap.find(7u32) {
    .some(node) { cycle_depth = node.depth }
    .none {}
  }
  assert cycle_depth == -1i32
  let bad_audit = audit_tree(ref bad, 14u32)
  assert bad_audit.count_code(ISSUE_ZERO_KEY) == 1u32
  assert bad_audit.count_code(ISSUE_DUPLICATE_KEY) == 1u32
  assert bad_audit.count_code(ISSUE_MISSING_PARENT) == 1u32
  assert bad_audit.count_code(ISSUE_PARENT_CYCLE) == 3u32
  assert bad_audit.count_code(ISSUE_INVALID_BOUNDS) == 2u32
  assert bad_audit.count_code(ISSUE_MISSING_LABEL) == 1u32
  assert bad_audit.count_code(ISSUE_EMPTY_ROLE) == 1u32
  assert bad_audit.count_code(ISSUE_INVALID_FOCUS) == 1u32
  assert bad_audit.errors == 11u32 && !bad_audit.focus_valid && bad_audit.has_errors()

  let missing_focus = audit_tree(ref tree, 999u32)
  assert missing_focus.count_code(ISSUE_INVALID_FOCUS) == 1u32 && !missing_focus.focus_valid
  let plain_focus = audit_tree(ref tree, 10u32)
  assert plain_focus.count_code(ISSUE_INVALID_FOCUS) == 1u32 && !plain_focus.focus_valid

  var dirty = InputState.new()
  dirty.focus_order = List.from([11u32, 11u32, 999u32, 10u32])
  dirty.focused_id = 12u32
  var clean_tree = valid_tree()
  let dirty_audit = audit_input(ref clean_tree, ref dirty)
  assert dirty_audit.count_code(ISSUE_FOCUS_ORDER_DUPLICATE) == 1u32
  assert dirty_audit.count_code(ISSUE_FOCUS_ORDER_UNKNOWN) == 2u32
  assert dirty_audit.count_code(ISSUE_INVALID_FOCUS) == 1u32
  assert dirty_audit.count_code(ISSUE_FOCUSABLE_NOT_IN_ORDER) == 1u32
  assert dirty_audit.errors == 4u32 && dirty_audit.warnings == 1u32

  var tidy = InputState.new()
  tidy.focus_order = List.from([11u32, 12u32])
  tidy.focused_id = 11u32
  let tidy_audit = audit_input(ref clean_tree, ref tidy)
  assert tidy_audit.valid() && tidy_audit.issues.len() == 0usize && tidy_audit.focus_valid

  let snap_json = snap.to_json()
  let diff_json = diff.to_json()
  let bad_json = bad_audit.to_json()
  print("{\"snapshot\":{snap_json},\"diff\":{diff_json},\"bad\":{bad_json},\"dirty_errors\":{dirty_audit.errors},\"dirty_warnings\":{dirty_audit.warnings},\"tidy_valid\":{tidy_audit.valid()},\"missing_focus\":{missing_focus.count_code(ISSUE_INVALID_FOCUS)},\"plain_focus\":{plain_focus.count_code(ISSUE_INVALID_FOCUS)},\"cycle_depth\":{cycle_depth}}")
}
'''

def run(command, cwd=ROOT, timeout=600, expected=0):
    result = subprocess.run(command, cwd=cwd, capture_output=True,
                            text=True, timeout=timeout)
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def check_report(out):
    report = json.loads(out)
    snap = report["snapshot"]
    assert snap["focused"] == 11, snap
    nodes = {node["key"]: node for node in snap["nodes"]}
    assert [node["key"] for node in snap["nodes"]] == [10, 11, 12, 13], snap
    assert nodes[10]["depth"] == 0 and nodes[10]["parent"] == 0, nodes[10]
    assert nodes[11]["depth"] == 1 and nodes[11]["role"] == "button", nodes[11]
    assert nodes[11]["focused"] is True and nodes[11]["focusable"] is True, nodes[11]
    assert nodes[12]["depth"] == 1 and nodes[12]["role"] == "textbox", nodes[12]
    assert nodes[12]["focused"] is False, nodes[12]
    assert nodes[13]["depth"] == 2 and nodes[13]["parent"] == 11, nodes[13]
    children = [n["key"] for n in snap["nodes"] if n["parent"] == 10]
    assert children == [11, 12], children

    diff = report["diff"]
    assert diff["added"] == [14], diff
    assert diff["removed"] == [13], diff
    assert diff["changed"] == [{"key": 12, "fields": 32}, {"key": 11, "fields": 38}], diff
    assert diff["moved"] == [12, 11], diff

    bad = report["bad"]
    assert bad["valid"] is False and bad["focus_valid"] is False, bad
    assert bad["errors"] == 11 and bad["warnings"] == 0, bad
    counts = {}
    for issue in bad["issues"]:
        counts[issue["code"]] = counts.get(issue["code"], 0) + 1
        assert issue["severity"] == 1, issue
    assert counts == {1: 1, 2: 1, 3: 1, 4: 3, 5: 2, 7: 1, 8: 1, 9: 1}, counts

    assert report["dirty_errors"] == 4 and report["dirty_warnings"] == 1, report
    assert report["tidy_valid"] is True, report
    assert report["missing_focus"] == 1 and report["plain_focus"] == 1, report
    assert report["cycle_depth"] == -1, report
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--skip-aarch64", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler

    with tempfile.TemporaryDirectory(prefix="sweat-ui-semantics-") as tmp:
        check(compiler, Path(tmp), args.skip_aarch64)


def check(compiler, scratch, skip_aarch64):
    package = scratch / "sem-probe"
    (package / "src").mkdir(parents=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": "sem_probe", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    (package / "src/main.swt").write_text(CONSUMER)
    exe = scratch / "sem-probe-bin"

    run([compiler, "build", package, "--no-cache", "-o", exe])
    check_report(run([exe], cwd=scratch))
    print("native consumer passed")

    run([compiler, "build", package, "--no-cache", "--release", "-o", exe])
    check_report(run([exe], cwd=scratch))
    print("release consumer passed")

    if not skip_aarch64 and os.uname().machine == "x86_64":
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            run([compiler, "build", package, "--no-cache", "--release",
                 "--target", "aarch64-linux", "-o", exe])
            check_report(run([qemu, exe], cwd=scratch))
            print("AArch64 consumer passed under QEMU")
        else:
            print("SKIP AArch64 consumer: no qemu-aarch64")
    print("UI_SEMANTICS_TESTS_OK")


if __name__ == "__main__":
    main()
