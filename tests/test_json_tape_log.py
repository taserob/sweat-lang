#!/usr/bin/env python3
"""Tests for:
  1. Compact 16 B/entry zero-copy std.json.JsonTape (parse_tape / parse_tape_bounded):
     exact 16 B entry size, zero-copy StringView, Unicode surrogate unescaping,
     RFC 6901 JSON Pointer, RFC 8259 strict error rejection, >= 5x lower RSS/heap
     memory vs JsonDoc, and cross-target parity (x86-64, AArch64, Wasm32).
  2. Upgraded std.log: LOG_TRACE=5, LogFormat (Auto/Pretty/Json), Logger.from_env,
     Logger.debug/trace, Logger.with_field, zero-Map fluent builder
     (info_rec().str().int().u64().bool().emit() with single write(2) syscall),
     RAII LogSpan elapsed_us on Drop, and 100% backwards-compat info(msg, fields).
  3. Upgraded std.cli: subcommand(name, desc), help rendering, typed get_int,
     get_bool, and require_option.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = str(ROOT / "build" / "sweat-stage2")

passed = 0
failed = 0


def check(cond: bool, label: str, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {label}")
    else:
        failed += 1
        print(f"  [FAIL] {label}" + (f": {detail}" if detail else ""))


def run_cmd(cmd, cwd=None, env=None, timeout=60):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


CORE_TAPE_LOG_CLI_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module json_tape_log_cli_test

use std.json (
  JsonNode, JsonTapeEntry, JsonTape, parse_tape, parse_tape_bounded,
  JT_NULL, JT_FALSE, JT_TRUE, JT_INT, JT_NUMBER, JT_STR, JT_STR_ESC,
  JT_ARR_OPEN, JT_OBJ_OPEN
)
use std.log (
  LOG_TRACE, LOG_DEBUG, LOG_INFO, LOG_WARN, LOG_ERROR,
  LogFormat, Logger, LogSpan, level_name, format_record
)
use std.cli (CliApp)

fn test_json_tape() -> Bool {
  /* 1. Exact 16-byte compact entry (vs >= 120 B JsonNode) */
  if @size_of(JsonTapeEntry) != 16 { return false }
  if @size_of(JsonNode) < 100 { return false }

  let payload = "{\"name\":\"alice\",\"age\":37,\"neg\":-9223372036854775808,\"pi\":3.14159,\"ok\":true,\"none\":null,\"esc\":\"line1\\n\\u0041\\uD83D\\uDE00\",\"arr\":[10,{\"a/b\":\"tilde~val\"},false]}"
  let tape = parse_tape(payload) else { return false }
  let root = tape.root()
  if !tape.is_object(root) || tape.obj_len(root) != 8usize { return false }
  if tape.escaped_count() != 1usize { return false }
  if tape.entry(root).is_none() || tape.entry(999999usize).is_some() { return false }
  if tape.source().len() != payload.len() || tape.next_sibling(999999usize) != tape.len() { return false }

  /* Zero-copy StringView for unescaped strings */
  let name_idx = tape.obj_get(root, "name") else { return false }
  if tape.tag(name_idx) != JT_STR || !tape.str_eq(name_idx, "alice") { return false }
  let nv = tape.as_str_view(name_idx) else { return false }
  if nv.len() != 5usize || nv.to_string() != "alice" { return false }

  /* Full 64-bit signed integers + floats + bool + null */
  let age_idx = tape.obj_get(root, "age") else { return false }
  if (tape.as_int(age_idx) else 0) != 37 { return false }
  let neg_idx = tape.obj_get(root, "neg") else { return false }
  if (tape.as_int(neg_idx) else 0) != Int.min { return false }
  let pi_idx = tape.obj_get(root, "pi") else { return false }
  let piv = tape.as_number_view(pi_idx) else { return false }
  if piv.to_string() != "3.14159" { return false }
  let pif = tape.as_f64(pi_idx) else { return false }
  if pif < 3.14 || pif > 3.15 { return false }
  let ok_idx = tape.obj_get(root, "ok") else { return false }
  if !(tape.as_bool(ok_idx) else false) { return false }
  let none_idx = tape.obj_get(root, "none") else { return false }
  if !tape.is_null(none_idx) { return false }

  /* Escaped string decoding including UTF-16 surrogate pair -> UTF-8 */
  let esc_idx = tape.obj_get(root, "esc") else { return false }
  if tape.tag(esc_idx) != JT_STR_ESC { return false }
  let esc_s = tape.as_str(esc_idx) else { return false }
  if esc_s != "line1\nA😀" { return false }

  /* Array navigation & RFC 6901 JSON Pointer with ~1 / ~0 */
  let arr_idx = tape.obj_get(root, "arr") else { return false }
  if tape.arr_len(arr_idx) != 3usize { return false }
  let a0 = tape.arr_get(arr_idx, 0usize) else { return false }
  if (tape.as_int(a0) else 0) != 10 { return false }
  let ptr_hit = tape.pointer("/arr/1/a~1b") else { return false }
  if !tape.str_eq(ptr_hit, "tilde~val") { return false }
  let ptr_bool = tape.pointer("/arr/2") else { return false }
  if (tape.as_bool(ptr_bool) else true) { return false }
  if tape.pointer("/arr/99").is_some() { return false }

  /* Strict RFC 8259 rejections */
  if parse_tape("01").is_ok() { return false }
  if parse_tape("{\"a\":1} trailing").is_ok() { return false }
  if parse_tape("\"bad\nctrl\"").is_ok() { return false }
  if parse_tape("\"\\uD800\"").is_ok() { return false }
  if parse_tape_bounded("[1,2,3,4,5]", 3usize, 1024usize).is_ok() { return false }
  if parse_tape_bounded("[1,2,3]", 64usize, 4usize).is_ok() { return false }
  true
}

fn test_log_and_cli() io -> Bool {
  /* 1. std.log levels, zero-Map builder, with_field, Pretty & Json formats, backwards compat */
  if LOG_TRACE != 5 || level_name(LOG_TRACE) != "TRACE" || level_name(LOG_DEBUG) != "DEBUG" {
    return false
  }
  let base = Logger.with_format("api", LOG_INFO, LogFormat.Json).with_field("env", "test")
  let jline = base.info_rec("served").str("path", "/health").int("status", 200).u64("bytes", 128u64).bool("ok", true).render()
  if !jline.contains("\"level\":\"INFO\"") || !jline.contains("\"service\":\"api\"") || !jline.contains("\"msg\":\"served\"") {
    return false
  }
  if !jline.contains("\"env\":\"test\"") || !jline.contains("\"path\":\"/health\"") || !jline.contains("\"status\":200") || !jline.contains("\"ok\":true") {
    return false
  }
  /* Suppressed below min_level renders empty */
  let filtered = base.debug_rec("hidden").str("k", "v").render()
  if !filtered.is_empty() { return false }

  /* Pretty mode */
  let plog = Logger.with_format("worker", LOG_TRACE, LogFormat.Pretty).with_field("id", "w1")
  let pline = plog.trace_rec("tick").int("n", 7).render()
  if !pline.contains("TRACE worker: tick") || !pline.contains("id=w1") || !pline.contains("n=7") {
    return false
  }

  /* Backwards-compatible Map API */
  var fields: Map[String, String] = Map.empty()
  (inout fields).set("k", "v")
  let old_fmt = Logger.new("legacy", LOG_INFO).format(LOG_INFO, "hello", fields)
  if !old_fmt.contains("\"fields\":{\"k\":\"v\"}") { return false }
  let direct_fmt = format_record("legacy", LOG_WARN, "msg", fields, 12345u64)
  if !direct_fmt.contains("\"ts\":12345") || !direct_fmt.contains("\"level\":\"WARN\"") { return false }

  /* 2. std.cli subcommand + typed get_int / get_bool / require_option */
  var app = CliApp.new("swtool", "demo tool")
  (inout app).subcommand("build", "Build project")
  (inout app).subcommand("test", "Run tests")
  (inout app).flag("verbose", "v", "Verbose output")
  (inout app).option("jobs", "j", "4", "Worker count")
  (inout app).option("color", "c", "true", "Enable color")
  (inout app).option("token", "t", "", "Required token")

  let help = app.help_text()
  if !help.contains("Commands:") || !help.contains("build") || !help.contains("test") { return false }

  let argv1: List[String] = ["build", "-v", "--jobs", "16", "--color=no", "--token", "secret123", "main.swt"]
  let m1 = app.try_parse(argv1) else { return false }
  if (m1.subcommand() else "") != "build" { return false }
  if !m1.has_flag("verbose") { return false }
  if (m1.get_int("jobs") else 0) != 16 { return false }
  if (m1.get_bool("verbose") else false) != true { return false }
  if (m1.get_bool("color") else true) != false { return false }
  if (m1.require_option("token") else "") != "secret123" { return false }
  if m1.positionals().len() != 1usize || m1.positionals()[0usize] != "main.swt" { return false }

  /* Missing required option & invalid int rejected */
  let argv2: List[String] = ["test", "--jobs", "not_a_num"]
  let m2 = app.try_parse(argv2) else { return false }
  if (m2.subcommand() else "") != "test" { return false }
  if m2.require_option("token").is_ok() { return false }
  if m2.get_int("jobs").is_ok() { return false }
  true
}

fn main() io -> Unit {
  if !test_json_tape() {
    std.io.eprintln("FAIL: test_json_tape")
    std.rt.exit(1i32)
  }
  if !test_log_and_cli() {
    std.io.eprintln("FAIL: test_log_and_cli")
    std.rt.exit(2i32)
  }
  std.io.println("JSON_TAPE_LOG_CLI_OK")
}
"""


LOG_STDERR_TEST_SRC = r"""@forbid(unsafe)
module log_stderr_test

use std.log (Logger)

fn scoped_work(ref log: Logger) io -> Unit {
  let _sp = log.span("db_query")
  log.debug_rec("step").str("table", "users").int("rows", 42).emit()
}

fn main() io -> Unit {
  let log = Logger.from_env("svc").with_field("node", "n1")
  scoped_work(log)
  log.info_rec("done").bool("ok", true).emit()
}
"""


JSON_RSS_BASE_SRC = r"""@forbid(unsafe)
module json_rss_base
use std.fs (read_to_string)

fn vmhwm_kb() io -> String {
  let st = read_to_string("/proc/self/status") else { return "VmHWM: 0 kB" }
  for line in st.split("\n") {
    if line.starts_with("VmHWM:") { return line }
  }
  "VmHWM: 0 kB"
}

fn main() io -> Unit {
  let path = std.env.arg_at(1usize) else { return }
  let raw = read_to_string(path) else { return }
  let n = raw.len()
  let hwm = vmhwm_kb()
  std.io.println("RAW={n} {hwm}")
}
"""

JSON_RSS_DOC_SRC = r"""@forbid(unsafe)
module json_rss_doc
use std.fs (read_to_string)
use std.json (parse, JsonNode)
use std.rt (heap_alloc_count, to_usize)

fn vmhwm_kb() io -> String {
  let st = read_to_string("/proc/self/status") else { return "VmHWM: 0 kB" }
  for line in st.split("\n") {
    if line.starts_with("VmHWM:") { return line }
  }
  "VmHWM: 0 kB"
}

fn main() io -> Unit {
  let path = std.env.arg_at(1usize) else { return }
  let raw = read_to_string(path) else { return }
  let a0 = heap_alloc_count()
  let doc = parse(raw) else { return }
  let a1 = heap_alloc_count()
  let n = doc.nodes.len()
  let node_bytes = n * to_usize(@size_of(JsonNode))
  let hwm = vmhwm_kb()
  std.io.println("NODES={n} STRUCT_BYTES={node_bytes} ALLOCS={a1 - a0} {hwm}")
}
"""


JSON_RSS_TAPE_SRC = r"""@forbid(unsafe)
module json_rss_tape
use std.fs (read_to_string)
use std.json (parse_tape)
use std.rt (heap_alloc_count)

fn vmhwm_kb() io -> String {
  let st = read_to_string("/proc/self/status") else { return "VmHWM: 0 kB" }
  for line in st.split("\n") {
    if line.starts_with("VmHWM:") { return line }
  }
  "VmHWM: 0 kB"
}

fn main() io -> Unit {
  let path = std.env.arg_at(1usize) else { return }
  let raw = read_to_string(path) else { return }
  let a0 = heap_alloc_count()
  let tape = parse_tape(raw) else { return }
  let a1 = heap_alloc_count()
  let n = tape.len()
  let tape_bytes = tape.backing_bytes()
  let hwm = vmhwm_kb()
  std.io.println("ENTRIES={n} STRUCT_BYTES={tape_bytes} ALLOCS={a1 - a0} {hwm}")
}
"""


def extract_kv(line: str, key: str) -> int:
    for part in line.split():
        if part.startswith(key + "="):
            return int(part.split("=", 1)[1])
    return 0


def parse_vmhwm_kb(line: str) -> int:
    idx = line.find("VmHWM:")
    if idx < 0:
        return 0
    parts = line[idx:].split()
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_COMPILER)
    args = ap.parse_args()
    compiler = args.compiler

    with tempfile.TemporaryDirectory(prefix="sweat-json-log-") as tmp:
        td = Path(tmp)

        print("=== 1. Native x86-64: JsonTape + Upgraded std.log + std.cli (0 leaks) ===")
        # Verify safe code cannot forge JsonTape with bogus out-of-bounds offsets
        forge_src = td / "forge_tape.swt"
        forge_src.write_text(
            "@forbid(unsafe)\nmodule bad_tape\nuse std.json (JsonTape, JsonTapeEntry, JT_STR)\n"
            "fn main() -> Unit {\n"
            "  let e = JsonTapeEntry(tag: JT_STR, flags: 0u8, pad: 0u16, a: 0x10000000u32, b: 64u64)\n"
            "  let t = JsonTape(entries: [e], src: \"\", escaped: [])\n"
            "  let _ = t.as_str(0usize)\n"
            "}\n"
        )
        rf = run_cmd([compiler, "check", str(forge_src), "--no-cache"])
        check(
            rf.returncode != 0,
            "static rejection of forged JsonTape struct literal (private fields prevent OOB read)",
            f"rc={rf.returncode} out={rf.stdout!r} err={rf.stderr!r}",
        )

        core_src = td / "core.swt"
        core_src.write_text(CORE_TAPE_LOG_CLI_SRC)
        exe_x64 = td / "core_x64"
        r = run_cmd([compiler, "build", str(core_src), "--release", "--forbid-unsafe", "--check-leaks", "--no-cache", "-o", str(exe_x64)])
        check(r.returncode == 0, "compile core x86-64 --forbid-unsafe --check-leaks", r.stderr[:400])
        if r.returncode == 0:
            rr = run_cmd([str(exe_x64)])
            check(rr.returncode == 0 and "JSON_TAPE_LOG_CLI_OK" in rr.stdout, "run core x86-64 (0 leaks)", rr.stderr[:300])

        print("\n=== 2. JsonTape vs JsonDoc 5x+ Memory / RSS Drop Benchmark ===")
        # Generate a realistic ~4.5 MB JSON array of 20,000 structured records
        objs = [
            {
                "id": i,
                "user": f"user_{i:05d}",
                "email": f"user_{i:05d}@example.org",
                "org": f"department_{i % 64}_team_{i % 16}",
                "bio": f"Systems engineer #{i} building zero-libc native binaries",
                "active": (i % 3 != 0),
                "score": 98.5 + (i % 10) * 0.1,
                "tags": ["sweat", "systems", "zero-libc"],
            }
            for i in range(20000)
        ]
        json_file = td / "payload.json"
        json_file.write_text(json.dumps(objs, separators=(",", ":")))

        base_src = td / "bench_base.swt"
        doc_src = td / "bench_doc.swt"
        tape_src = td / "bench_tape.swt"
        base_src.write_text(JSON_RSS_BASE_SRC)
        doc_src.write_text(JSON_RSS_DOC_SRC)
        tape_src.write_text(JSON_RSS_TAPE_SRC)
        base_exe = td / "bench_base"
        doc_exe = td / "bench_doc"
        tape_exe = td / "bench_tape"
        rb = run_cmd([compiler, "build", str(base_src), "--release", "--no-cache", "-o", str(base_exe)])
        rd = run_cmd([compiler, "build", str(doc_src), "--release", "--no-cache", "-o", str(doc_exe)])
        rt = run_cmd([compiler, "build", str(tape_src), "--release", "--no-cache", "-o", str(tape_exe)])
        check(rb.returncode == 0 and rd.returncode == 0 and rt.returncode == 0, "compile JsonDoc & JsonTape RSS benchmarks", rb.stderr + rd.stderr + rt.stderr)
        if rb.returncode == 0 and rd.returncode == 0 and rt.returncode == 0:
            ob = run_cmd([str(base_exe), str(json_file)]).stdout.strip()
            od = run_cmd([str(doc_exe), str(json_file)]).stdout.strip()
            ot = run_cmd([str(tape_exe), str(json_file)]).stdout.strip()
            struct_doc = extract_kv(od, "STRUCT_BYTES")
            struct_tape = extract_kv(ot, "STRUCT_BYTES")
            allocs_doc = extract_kv(od, "ALLOCS")
            allocs_tape = extract_kv(ot, "ALLOCS")
            hwm_base = parse_vmhwm_kb(ob)
            hwm_doc = parse_vmhwm_kb(od)
            hwm_tape = parse_vmhwm_kb(ot)
            delta_doc = max(1, hwm_doc - hwm_base)
            delta_tape = max(1, hwm_tape - hwm_base)
            delta_ratio = delta_doc / delta_tape
            total_ratio = (hwm_doc / hwm_tape) if hwm_tape > 0 else 0.0
            check(
                struct_tape > 0 and delta_ratio >= 5.0 and allocs_tape <= 10 and allocs_doc > 100000,
                f"JsonTape >= 5x lower parser RSS (parser delta: {delta_tape} KiB vs {delta_doc} KiB = {delta_ratio:.2f}x; total VmHWM: {hwm_tape} KiB vs {hwm_doc} KiB = {total_ratio:.2f}x; allocs: {allocs_tape} vs {allocs_doc})",
                f"base={ob!r}, doc={od!r}, tape={ot!r}",
            )

        print("\n=== 3. std.log from_env, RAII LogSpan & Single-write(2) Atomic Output ===")
        log_src = td / "log_stderr.swt"
        log_src.write_text(LOG_STDERR_TEST_SRC)
        log_exe = td / "log_stderr"
        rl = run_cmd([compiler, "build", str(log_src), "--release", "--forbid-unsafe", "--check-leaks", "--no-cache", "-o", str(log_exe)])
        check(rl.returncode == 0, "compile std.log env/span test", rl.stderr[:400])
        if rl.returncode == 0:
            env = os.environ.copy()
            env["SWEAT_LOG"] = "debug"
            env["SWEAT_LOG_FORMAT"] = "json"
            r_log = run_cmd([str(log_exe)], env=env)
            lines = [ln for ln in r_log.stderr.splitlines() if ln.strip()]
            parsed = [json.loads(ln) for ln in lines] if len(lines) == 3 else []
            check(
                r_log.returncode == 0
                and len(parsed) == 3
                and parsed[0]["level"] == "DEBUG"
                and parsed[0]["msg"] == "step"
                and parsed[0]["fields"]["node"] == "n1"
                and parsed[0]["fields"]["rows"] == 42
                and parsed[1]["msg"] == "db_query"
                and "elapsed_us" in parsed[1]["fields"]
                and parsed[2]["msg"] == "done"
                and parsed[2]["fields"]["ok"] is True,
                "from_env JSON + with_field + zero-Map emit + RAII LogSpan elapsed_us",
                f"rc={r_log.returncode} stderr={r_log.stderr!r}",
            )

            # Verify single write(2) syscall per log line under strace
            if shutil.which("strace"):
                st = run_cmd(["strace", "-e", "trace=write", str(log_exe)], env=env)
                fd2_writes = [ln for ln in st.stderr.splitlines() if ln.startswith("write(2,")]
                check(
                    len(fd2_writes) == 3,
                    f"single atomic write(2) syscall per log line (observed {len(fd2_writes)} writes for 3 records)",
                    f"writes={fd2_writes!r}",
                )

        print("\n=== 4. Cross-Target Parity (AArch64 QEMU & Wasm32 Node WASI) ===")
        exe_a64 = td / "core_a64"
        ra = run_cmd([compiler, "build", str(core_src), "--target", "aarch64-linux", "--release", "--forbid-unsafe", "--no-cache", "-o", str(exe_a64)])
        check(ra.returncode == 0, "compile aarch64-linux", ra.stderr[:400])
        if ra.returncode == 0 and shutil.which("qemu-aarch64-static"):
            qa = run_cmd(["qemu-aarch64-static", str(exe_a64)])
            check(qa.returncode == 0 and "JSON_TAPE_LOG_CLI_OK" in qa.stdout, "run aarch64-linux under QEMU", qa.stderr[:300])

        exe_wasm = td / "core.wasm"
        rw = run_cmd([compiler, "build", str(core_src), "--target", "wasm32", "--release", "--forbid-unsafe", "--no-cache", "-o", str(exe_wasm)])
        check(rw.returncode == 0, "compile wasm32", rw.stderr[:400])
        if rw.returncode == 0 and shutil.which("node"):
            runner = td / "run_wasi.mjs"
            runner.write_text(
                "import fs from 'node:fs'; import { WASI } from 'node:wasi';\n"
                "const wasi = new WASI({ version: 'preview1', args: ['test'], env: {} });\n"
                "const mod = await WebAssembly.compile(fs.readFileSync(process.argv[2]));\n"
                "const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());\n"
                "wasi.start(inst);\n"
            )
            nw = run_cmd(["node", str(runner), str(exe_wasm)])
            check(nw.returncode == 0 and "JSON_TAPE_LOG_CLI_OK" in nw.stdout, "run wasm32 under Node WASI", nw.stderr[:300])

    print(f"\nSummary (test_json_tape_log): {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
