"""Independent verification harness for the Sweat Language Index adapter.

Attribution: the adapter targets the shared trees and catalogue harness of
Language Index (https://github.com/ParkerrDev/language-index).  Sweat is
MIT-licensed (see the Sweat repository's LICENSE).  This harness never edits
the Language Index checkout: it loads the adapter under the package context
with bytecode writes disabled and keeps builds, caches, HOME and temporary
files under one private work directory.

Example:
    python3 verify.py \
      --index /path/to/language-index \
      --compiler /path/to/bin/sweat \
      --archive /path/to/canonical.swt

Checks: interface and blank release metadata, attribution, exact canonical
source bytes (always by length/SHA-256 and byte-for-byte when --archive is
given), 96-kernel/driver structure and rule counts, fmt --check,
check --forbid-unsafe, adapter.build(), original and rewritten synthetic trees,
both official correctness passes (33,940 answers), a separate zero-allocation
replay of the same inputs with a positive control, and a differential edge
suite against the unmodified upstream catalogue/sweat.py baseline (5,675
inputs including traps) plus invalid invocations and buffered-output checks.
"""
from __future__ import annotations

import argparse
import ast
import collections
import contextlib
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ADAPTER_PATH = HERE / "sweat.py"
EXPECTED_BYTES = 8565
EXPECTED_SHA256 = "e5ec912d9fc466becec44a352af43e1ae10869031eee55cc34e17f9e5ec1f7e2"
BASELINE_SHA256 = "45a0291edcc515165ff515759d5dd40a26db21023f0149afae26fe6166ba6778"
# Cross-checked with the published Sweat 1.1.2 executable as well as a
# recompilation. A compiler regression could otherwise affect both builds.
EDGE_SHA256 = "af485096f4c3bbd6a9e063a3b3fc3926ead25561c879077cdea28bed910fd645"
# emit.body reads the first 48 trees from field/programs/*/main.c.
FIELD_SHA256 = "46beb68dfa94b02dba06d51626636e87516df33c8e5e4343e99160f9a2d52552"
# Pin the tree translator, oracle and extra cases even when running without
# the timing archive. Paths are relative to evaluation/matched/.
UPSTREAM = {
    "../field/cases.py": "6e023b936b19ba7fcde8d9c296e61ecfc07e5880eb2e935d3c944b939a5f1d80",
    "cases.py": "f50200fe0d8c241ae38ef1dc726022cdfe6d75ce168bbcdcd7383103139dda46",
    "programs.py": "7c61e226e1259877575b1133b7e3045bc755e282d66497ee5d8080d1250330c0",
    "emit.py": "523ad60e6d3c7e8d93f735fb0790fc0341a2939d7309c2e331c894a914fe58f1",
    "run.py": "2e17f7add2d7d2b4df507dbe9224aed5b934b2fda8d4fe8f8deb16ae5a0c3755",
    "correctness.py": "1869017daa2df88e70d392dc8b5dc39b1add45d2c9876d658865e03b5ecdce7b",
    "catalogue/__init__.py": "47470b67c5cb227d9f7622ebd8e8642c5316134e72911689c12b695c8bdc5c9d",
    "catalogue/check.py": "d4df739b82033f74af92edd6a4ec2fe306d3adb622ca8c104113ea07db0540c6",
    "catalogue/sweat.py": "9da7622fc9ef3f03a8f672895cfb9465f9813b8716764c3726e9b592fd7acf6e",
}
# Each digest covers task order, actual input strings and exact expected output.
BATCHES = (
    ("base", 96, 15360, "2b1e69d16739b7ecad700ad472d01b25308e17ffc62409b319139ff27f5bdfd6"),
    ("base+extra", 192, 18580, "eca8fa9862aa0c2ec97eee4252eecb3a33db2265ecd0d571a3ad1a733ae41aae"),
)
OFFICIAL_TASKS = 96
TOTAL_ANSWERS = 33940
INT_MAX = 2**63 - 1
INT_MIN = -(2**63)

# --- edge differential corpus (all 96 tasks; shared with the audit) ---
NUM_BASE = [
    -5, -2, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 25, 32, 64,
    100, 127, 128, 255, 256, 257, 1000,
]
NUM_EXTRA = {
    "zeros": [10**18, INT_MAX, INT_MIN, -10**18],
    "root": [INT_MAX, INT_MAX - 1, INT_MIN, 10**18, 2**62],
    "totient": [-100, 12, 97, 1000, 10**6],
    "divisors": [-100, 6, 36, 1000, 10**6, 10**8],
    "prime": [-100, 17, 97, 1000, 10**6, 2147483647],
    "factors": [-100, 12, 16, 97, 1000, 10**6, 10**8],
    "fibonacci": [-100, 20, 50, 100, 1000],
    "collatz": [-100, 27, 97, 1000, 10**6, INT_MIN, INT_MAX],
    "modpower": [INT_MAX, INT_MIN, 10**18, -10**18],
    "josephus": [-100, 100, 1000, 10000],
    "reverse": [INT_MAX, INT_MIN, 10**18, -10**18],
    "fraction": [INT_MAX, INT_MIN, 10**18, -10**18],
    "coins": [7, 20, 256, 257, 258, INT_MAX, INT_MIN],
    "ones": [INT_MAX, INT_MIN, 10**18],
    "trailing": [-100, -2, 16, 32, 64, 100, 256, 1023, 65535, 10**6, INT_MIN, INT_MAX],
    "mirror": [INT_MAX, INT_MIN, 10**18, -10**18],
    "varint": [INT_MAX, INT_MIN, 10**18, -10**18],
    "catalan": [-10, 3, 5, 10, 20, 30, 33, 34, 40, 100, INT_MAX, INT_MIN],
    "choose": [-10, 3, 5, 10, 100, 512, 10**6, INT_MAX, INT_MIN],
    "partition": [-100, 5, 7, 8, 10, 20, 100, 256, 257, 258, 1000, INT_MAX, INT_MIN],
    "residue": [-10, 5, 10, 100, 1024, 10000],
    "inverse": [1, 2, 3, 4, 5, 100, 1008],
}
STR_COMMON = [
    "", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9",
    "00", "01", "09", "10", "12", "37", "47", "49", "50", "54", "55", "56",
    "97", "99", "100", "255", "256", "257", "1234567890", "0000000000",
    "9999999999", "a", "z", "A", "Z", "abc", "hello", "hello world",
    "a b c", "  ", "\t", "1\t2", "1,2,3", '"a,b"', '1,2,"3,4"',
    "(())", "(()", "())", "()()", "%37", "37", "377", "abab", "abcabc",
    "aaaa", "abacaba", "aabbcc", "racecar", "banana", "\n", "\r", "!", "~", "\x7f",
]
STR_EXTRA = {
    "words_ascii": [" a  b ", "a\tb c", "   ", "a", " a"],
    "tabs": ["\t\t", "a\tb\t", "\ta", "a\t", "1234567\t8"],
    "csv_fields": ['"a,b",c', 'a,"b""c"', '"a,b', 'a,b,c', ',', '"",', 'a,"b,c",d'],
    "capitals": ["aA", "Zz", "aBcD", "aZ", "Az", "aaZZ"],
    "percent": ["%", "%%", "%%%", "a%b", "%a", "a%", "%%a%%"],
    "depth": ["((()))", "())(", "(((", ")))", "()()()"],
    "luhn": ["0", "00", "1234567890", "12345678901", "9999999999999999"],
    "binary": ["0", "1", "10", "101", "111111", "2"],
    "clock_time": ["12:34", "23:59", "24:00", "00:60", "99:99", "12:3", "12345", "00:00", " 1:23"],
    "identifier": ["_a1", "1a", "a-b", "_", "a_", "Z", "a1_", "a b", "0", "abc"],
    "ipv4": ["1.2.3.4", "0.0.0.0", "255.255.255.255", "256.0.0.1", "01.2.3.4", "1.2.3", "1.2.3.4.5", "1..3.4", "1.2.3.", ".1.2.3", "1.2.3.04"],
    "peaks": ["132", "123", "111", "12", "1", "213", "1324"],
    "water": ["12321", "1111", "98765", "0", "12"],
    "smoothing": ["1234", "0000", "9999", "12", "1"],
    "maxsum": ["123456", "000000", "999999", "12"],
    "equilibrium": ["12321", "1111", "1", "12", "10", "000", "1230"],
    "balanced": ["12321", "000", "111", "12", "0", "55"],
    "alternating": ["1212", "1122", "0", "12", "1357", "2468", "000"],
    "window": ["12345", "123456", "1234", "1234567", "999999"],
    "palindromes": ["aa", "aba", "abba", "abc", "aaaa", "abacaba", "a"],
    "period": ["abab", "aaaa", "abcabc", "abcd", "a", "ababa"],
    "rotation": ["ba", "ab", "cba", "abc", "bca", "a", "aaaa", "abab"],
    "bigrams": ["abab", "aaaa", "abcabc", "ab", "a", "aba", "abcba"],
    "border": ["abab", "aaaa", "abcab", "a", "abcabc", "ababa"],
    "common": ["abcabc", "aaaa", "abcd", "ababab", "abcab", "a"],
    "lis": ["123", "321", "1324", "111", "", "0123456789", "909"],
    "nonadjacent": ["1234", "0000", "9999", "12", "1"],
    "decode": ["0", "1", "2", "5", "6", "10", "12", "50", "120", "126", "999", "222"],
    "jumps": ["0", "1", "2", "3", "10", "11", "12", "210", "301", "999", "00"],
    "edit": ["a" * n for n in range(0, 20)] + ["ab" * n for n in range(1, 10)],
    "adler": ["", "0", "123456789", "abcdef", "a" * 300],
    "fletcher": ["", "0", "123456789", "abcdef", "a" * 300],
    "isbn": ["0" * 12, "123456789012", "000000000000", "999999999999"],
    "insertion": ["", "0", "12", "21", "9876543210", "a" * 40],
    "inversions": ["", "0", "12", "21", "9876543210", "0123456789"],
    "select_k": ["", "0", "9", "00", "99", "0123456789", "9999999999", "1234", "a", "2"],
    "lower_bound": ["", "0", "4", "5", "6", "0123456789", "4444555566", "a"],
    "first_pair": ["", "3", "37", "337", "373", "37" * 10, "a37b"],
    "find_wild": ["", "a", "ab", "aba", "abc", "abac", "aaa", "12321", "abca"],
    "area": ["", "12", "1234", "123456", "12" * 20, "a"],
    "diameter": ["", "12", "1234", "123456", "12" * 20, "a"],
    "manhattan": ["", "0", "12", "1234", "98765"],
    "squared": ["", "12", "1234", "123456", "12" * 20, "a"],
    "dot": ["", "12", "1234", "123456", "12" * 20, "a"],
    "variance": ["", "12", "1234", "123456", "12" * 20, "a"],
    "drawdown": ["", "0", "12", "21", "1234", "98765"],
    "trades": ["", "0", "12", "21", "1234", "98765"],
    "interest": ["", "0", "1", "12", "50", "99", "123456"],
    "run_bytes": ["", "0", "00", "01", "0011", "0123456789"],
    "delta": ["", "0", "00", "12", "21", "0123456789", "9999999999"],
    "polynomial": ["", "a", "z", "abc", "hello", "azby"],
    "caesar": ["", "a", "z", "abc", "hello", "azby"],
    "pangram": ["", "abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz", "a" * 26],
    "vowels": ["", "a", "aeiou", "hello", "AEIOU", "xyz"],
    "walk": ["", "0", "1", "4", "5", "54", "45", "55", "44", "543210", "999"],
    "carpark": ["", "0", "4", "5", "54", "45", "555555555555", "44444444"],
    "debounce": ["", "0", "5", "55", "555", "5555", "54445", "4445"],
    "convolution": ["", "12", "1234", "123456", "12" * 20, "a"],
    "autocorr": ["", "123", "1234", "123456", "12345"],
    "threshold": ["", "12", "1234", "13579", "24680", "505", "555"],
    "unique": ["", "0", "00", "0123456789", "9999999999", "a", "2"],
    "mode": ["", "0", "00", "0123456789", "9999999999", "a", "2"],
    "collisions": ["", "0", "00", "0123456789", "9999999999", "a", "2"],
    "components": ["", "0", "01", "0123", "0123456789", "01234567890123456789", "1", "a"],
    "reach": ["", "0", "01", "0123", "0123456789", "01234567890123456789", "1", "a"],
    "max_degree": ["", "0", "00", "0123456789", "9999999999", "a", "2"],
    "makespan": ["", "0", "12", "1234", "98765"],
    "waiting": ["", "0", "12", "1234", "98765"],
    "backlog": ["", "0", "12", "1234", "98765", "55555"],
}
DRIVER_CASES = [
    [], ["abc"], ["-1"], ["96"], ["97"], ["0"], ["0", "5"],
    ["0", "5", "25", "100"], ["12"], ["12", ""],
    ["12", "a", "hello world", "37"], ["44", str(INT_MAX)], ["-5"],
    ["0", "not-an-int"], ["0", str(INT_MIN)],
]


def fail(message):
    raise SystemExit(f"FAIL: {message}")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require_file(path, expected):
    if not path.is_file() or digest(path.read_bytes()) != expected:
        fail(f"missing or mismatched file: {path}")


def load_adapter(index):
    index = Path(index).resolve()
    matched = index / "evaluation/matched"
    for name, sha in UPSTREAM.items():
        require_file(matched / name, sha)
    field = {p.parent.name: digest(p.read_bytes())
             for p in (matched.parent / "field/programs").glob("*/main.c")}
    if digest(json.dumps(field, sort_keys=True).encode()) != FIELD_SHA256:
        fail("field program names or contents differ from Edition 10")
    if str(index) not in sys.path:
        sys.path.insert(0, str(index))
    from evaluation.matched import catalogue
    if Path(catalogue.__file__).resolve() != matched / "catalogue/__init__.py":
        fail(f"imported a different Language Index checkout: {catalogue.__file__}")

    name = "evaluation.matched.catalogue._language_index_sweat_verify"
    spec = importlib.util.spec_from_file_location(name, ADAPTER_PATH)
    if spec is None or spec.loader is None:
        fail(f"cannot load adapter from {ADAPTER_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def read_reference(path):
    path = Path(path).resolve()
    if path.is_dir():
        for candidate in (path / "adapters/tree-ranges.swt", path / "tree-ranges.swt"):
            if candidate.is_file():
                return candidate.read_bytes()
        fail(f"no tree-ranges.swt under {path}")
    if not path.is_file():
        fail(f"missing reference archive {path}")
    if path.suffix == ".swt":
        return path.read_bytes()
    if tarfile.is_tarfile(path):
        with tarfile.open(path, "r:*") as archive:
            members = [
                member for member in archive.getmembers()
                if member.isfile() and (
                    member.name == "tree-ranges.swt"
                    or member.name.endswith("/tree-ranges.swt"))
            ]
            if not members:
                fail(f"no tree-ranges.swt in archive {path}")
            chosen = min(members, key=lambda member: len(member.name))
            extracted = archive.extractfile(chosen)
            if extracted is None:
                fail(f"cannot read {chosen.name} from {path}")
            return extracted.read()
    fail(f"unrecognized reference archive format: {path}")


def parse_reference(text):
    lines = text.splitlines()
    header = "\n".join(lines[:4])
    kernels = {}
    for line in lines:
        match = re.match(r"^q(\d+) ", line)
        if match:
            kernels[int(match.group(1))] = line
    if list(kernels) != list(range(OFFICIAL_TASKS)):
        fail(f"reference kernel count {len(kernels)}")
    marker = "fn main() io fails IoError -> Unit {"
    if marker not in text:
        fail("reference driver marker missing")
    driver = text[text.index(marker):].rstrip("\n")
    return header, kernels, driver


WORK_DIRS = {"HOME": "home", "TMPDIR": "tmp", "XDG_CACHE_HOME": "cache",
             "SWEAT_CACHE_DIR": "sweat-cache"}


def work_environment(work):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    for key, sub in WORK_DIRS.items():
        (work / sub).mkdir(parents=True, exist_ok=True)
        env[key] = str(work / sub)
    return env


@contextlib.contextmanager
def private_environment(env):
    keys = (*WORK_DIRS, "PYTHONDONTWRITEBYTECODE")
    old = {key: os.environ.get(key) for key in keys}
    os.environ.update({key: env[key] for key in keys})
    try:
        yield
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def run_checked(args, cwd, env, timeout, label):
    result = subprocess.run(
        [str(arg) for arg in args], cwd=cwd, env=env,
        capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        fail(f"{label} failed ({result.returncode}):\n{result.stdout}{result.stderr}")
    return result


def verify_release(adapter, compiler):
    """Allow development builds until the adapter names a published tool."""
    if (adapter.VERSION, adapter.REVISION, adapter.DIGEST) == ("", "", ""):
        return
    if not (re.fullmatch(r"\d+\.\d+\.\d+", adapter.VERSION)
            and re.fullmatch(r"[0-9a-f]{40}", adapter.REVISION)
            and re.fullmatch(r"[0-9a-f]{64}", adapter.DIGEST)):
        fail("expected a complete release version, commit and compiler SHA-256")
    if compiler is not None:
        require_file(compiler, adapter.DIGEST)


def verify_interface_and_source(adapter, archive, compiler):
    from evaluation.matched.cases import NUMERIC, TASKS
    from evaluation.matched.emit import body

    for field, expected in (
        ("NAME", "Sweat"), ("KEY", "sweat"), ("TOOL", "bin/sweat"),
        ("LICENSE", "MIT"), ("ARTIFACT", "suite"), ("LAUNCH", ["./suite"]),
        ("RUN_ENV", {}),
    ):
        if getattr(adapter, field) != expected:
            fail(f"adapter.{field}={getattr(adapter, field)!r}, expected {expected!r}")
    if getattr(adapter, "INPUT", "argv") != "argv":
        fail(f"adapter.INPUT={adapter.INPUT!r}, expected 'argv'")
    verify_release(adapter, compiler)
    if not adapter.NOTE or not adapter.SOURCE:
        fail("adapter NOTE/SOURCE must be nonempty")
    doc = adapter.__doc__ or ""
    if "Language Index" not in doc or "MIT" not in doc:
        fail("adapter docstring must include Language Index attribution and MIT licence")

    files = adapter.files()
    if list(files) != ["suite.swt"]:
        fail(f"files() keys {list(files)}")
    source = files["suite.swt"]
    data = source.encode()
    sha = digest(data)
    if len(data) != EXPECTED_BYTES or sha != EXPECTED_SHA256:
        fail(f"canonical source mismatch: bytes={len(data)} sha256={sha}")
    print(f"exact source: bytes={len(data)} sha256={sha}", flush=True)

    kernels = adapter.kernels()
    if list(kernels) != list(TASKS) or len(kernels) != OFFICIAL_TASKS:
        fail("kernels() must cover all 96 TASKS in order")
    if len(set(kernels.values())) != OFFICIAL_TASKS:
        fail("duplicate kernel source")
    numeric = sum(task in NUMERIC for task in TASKS)
    text = OFFICIAL_TASKS - numeric
    if (numeric, text) != (22, 74):
        fail(f"unexpected numeric/text split {numeric}/{text}")
    for index, task in enumerate(TASKS):
        kernel = kernels[task]
        param = "n" if task in NUMERIC else "s"
        if not (kernel.startswith(f"q{index} {param} =")
                or kernel.startswith(f"q{index} {param}->")):
            fail(f"kernel q{index} {task} has wrong prefix")
        if source.count(kernel) != 1:
            fail(f"kernel q{index} {task} must appear exactly once")

    if archive is not None:
        reference = read_reference(archive)
        if data != reference:
            fail("generated suite.swt differs from reference archive bytes")
        reference_text = reference.decode()
        header, ref_kernels, ref_driver = parse_reference(reference_text)
        if not source.startswith(header + "\n\n"):
            fail("generated header differs from reference")
        for index, task in enumerate(TASKS):
            if kernels[task] != ref_kernels[index]:
                fail(f"kernel q{index} {task} differs from reference")
        if adapter.driver() != ref_driver:
            fail("driver differs from reference")
        print(f"reference archive: exact bytes and all 96 kernels match ({archive})", flush=True)

    for token in ("use std.env (arg_count, arg_view, ArgView)",
                  "use std.io (StackBufWriter)"):
        if token not in source:
            fail(f"missing header line: {token}")
    for token in ("unsafe", "extern", "libc", "std.ffi", "std.net", "vtable", "vlength"):
        if token in source:
            fail(f"forbidden token in emitted source: {token}")

    kernel_texts = list(kernels.values())
    for kernel in kernel_texts:
        if re.search(r"\b(?:vn|vs|vtable|vlength)\b", kernel):
            fail(f"legacy v-prefixed token in kernel: {kernel[:80]}")
    counts = {
        "for": sum(k.count("for ") for k in kernel_texts),
        "while": sum(k.count("while ") for k in kernel_texts),
        "zero locals": sum(k.count("var ") for k in kernel_texts),
        "var table[257]": sum(k.count("var table[257]") for k in kernel_texts),
        "else if": sum(k.count("else if") for k in kernel_texts),
        "postfix updates": sum(len(re.findall(r"(?:\+\+|--)", k)) for k in kernel_texts),
        "table updates": sum(len(re.findall(r"table\[[^]]*\]\+\+", k)) for k in kernel_texts),
        "remainder assignments": sum(k.count("%=") for k in kernel_texts),
    }
    expected_counts = {
        "for": 52, "while": 28,
        "zero locals": 43, "var table[257]": 12, "else if": 1,
        "postfix updates": 46, "table updates": 4, "remainder assignments": 1,
    }
    if counts != expected_counts:
        fail(f"structural counts {counts}, expected {expected_counts}")
    print(f"structure: {numeric} numeric, {text} text, {counts}", flush=True)

    rule_counts = collections.Counter()
    compounds = 0
    inlined_lengths = 0
    for task in TASKS:
        nodes = copy.deepcopy(body(task))
        emitter = adapter.Emitter(task, adapter.rewrite_tree(nodes, task))
        if emitter.hoisted:
            fail(f"{task}: unexpected declaration hoist: {sorted(emitter.hoisted)}")
        if emitter.inline_len:
            inlined_lengths += 1
        for candidate in adapter.analyze_tree(nodes).candidates:
            rule_counts[candidate.rule] += 1
        for node in ast.walk(ast.Module(body=nodes, type_ignores=[])):
            if isinstance(node, ast.Assign) and adapter._compound_assign(node):
                compounds += 1
    expected_rules = collections.Counter({
        "simple": 83, "offset": 5, "inclusive_body_dominates_exit": 4,
        "inclusive_bound_lt_intmax": 3, "inclusive_literal": 1,
    })
    if rule_counts != expected_rules or compounds != 5 or inlined_lengths != 34:
        fail(f"rule counts {dict(rule_counts)}, compounds={compounds}, lengths={inlined_lengths}")
    print(f"rules: {dict(rule_counts)} compounds={compounds} lengths={inlined_lengths} hoists=0",
          flush=True)
    return source


def check_native_suite(binary):
    sys.path.insert(0, str(HERE.parent))
    try:
        from elf_checks import assert_zero_libc_pie, parse_elf64
    finally:
        sys.path.pop(0)
    ok, error = assert_zero_libc_pie(binary)
    if not ok:
        fail(f"{binary}: {error}")
    _, machine, headers, _ = parse_elf64(binary)
    if machine != 62 or any(h[0] == 2 for h in headers):  # EM_X86_64, PT_DYNAMIC
        fail(f"{binary}: expected a static x86-64 PIE")


def build_new(adapter, compiler, work, env):
    folder = work / "new"
    folder.mkdir(parents=True)
    tools = work / "tools"
    (tools / "bin").mkdir(parents=True, exist_ok=True)
    link = tools / "bin/sweat"
    if link.exists() or link.is_symlink():
        link.unlink()
    os.symlink(compiler, link)
    for name, text in adapter.files().items():
        (folder / name).write_text(text)
    source = folder / "suite.swt"
    require_file(source, EXPECTED_SHA256)
    run_checked([compiler, "fmt", "--check", "--no-cache", source], folder, env, 60, "fmt --check")
    run_checked([compiler, "check", source, "--forbid-unsafe", "--no-cache", "--human"],
                folder, env, 60, "check --forbid-unsafe")
    print("fmt --check and check --forbid-unsafe: ok", flush=True)
    with private_environment(env):
        built = adapter.build(folder, tools)
    require_file(source, EXPECTED_SHA256)
    if built != ["suite"]:
        fail(f"adapter.build() returned {built!r}")
    artifact = folder / "suite"
    if not artifact.is_file():
        fail(f"missing build artifact {artifact}")
    binary = work / "new-suite"
    shutil.copy2(artifact, binary)
    check_native_suite(binary)
    print(f"build: {binary} ({binary.stat().st_size} bytes)", flush=True)
    return binary, folder


def build_baseline(compiler, work, env):
    from evaluation.matched.catalogue import sweat as upstream_sweat

    folder = work / "baseline"
    folder.mkdir(parents=True)
    for name, text in upstream_sweat.files().items():
        (folder / name).write_text(text)
    source = folder / "suite.swt"
    require_file(source, BASELINE_SHA256)
    # Match the candidate's relative source path, including in backtraces.
    run_checked([
        compiler, "build", source.name, "--release", "--strip", "--forbid-unsafe",
        "--no-cache", "-o", "suite",
    ], folder, env, 180, "baseline build")
    require_file(source, BASELINE_SHA256)
    binary = work / "baseline-suite"
    shutil.copy2(folder / "suite", binary)
    check_native_suite(binary)
    print(f"baseline build: {binary} ({binary.stat().st_size} bytes)", flush=True)
    return binary, folder


def verify_generic_probes(adapter, compiler, work, env):
    """Run both forms of synthetic trees against independent expected results."""
    bounds, overflow = "index out of bounds", "integer overflow"
    byte_bounds = "ArgView.byte_at out of bounds"
    table = "table = [0] * 257\n"
    cases = [
        ("if n > 0:\n    i = 0\n    while i < n:\n        x = 1\n        i += 1\n"
         "else:\n    x = i\nreturn x", {0: 0, 3: 1}),
        ("if n > 0:\n    x = i\ni = 0\nwhile i < n:\n    i += 1\nreturn x", {0: 0, 3: 0}),
        ("return -9223372036854775808", {0: INT_MIN}),
        ("if n == -9223372036854775808:\n    return 1\nreturn 0", {0: 0, INT_MIN: 1}),
        ("x = -9223372036854775808\nreturn x", {0: INT_MIN}),
        ("y = n\ny += 1\nreturn (y + 1) * 2", {4: 12, INT_MAX: overflow}),
        ("i = 0\nwhile i < n:\n    x = i + 1\n    i += 1\nreturn x", {-1: 0, 0: 0, 4: 4}),
        ("x = 3\nx = x % 2\nreturn x", {0: 1}),
        ("x = 0\nif n > 0:\n    x += 1\nelse:\n    x -= 1\nreturn x", {1: 1, 0: -1}),
        ("if n > 0:\n    return 1\n    x = 2\nreturn 0", {2: 1, 0: 0}),
        ("return 1\nreturn 0", {0: 1}),
        (table + "table[1] = 42\nreturn table[0 - 1 + 2]", {0: 42}),
        (table + "table[1] = 7\nreturn table[1 + n]", {0: 7, -2: bounds, INT_MAX: overflow}),
        (table + "table[0] = 2\ntable[3] = 9\nreturn table[1 + table[0]]", {0: 9}),
        (table + "return table[-1]", {0: bounds}),
        (table + "return table[0 - 1]", {0: bounds}),
        (table + "return table[-9223372036854775808]", {0: bounds}),
        (table + "table[n] = table[n] + 1\nreturn table[n]", {256: 1, 257: bounds}),
        ("i = n\nwhile i <= n:\n    i += 1\nreturn 0", {0: 0, INT_MAX: overflow}),
        ("i = n\nwhile i <= n:\n    return i\n    i += 1\nreturn 0", {0: 0, INT_MAX: INT_MAX}),
        ("v = 0\ni = 0\nwhile i <= n - 1:\n    v += i\n    i += 1\nreturn v",
         {INT_MIN: overflow, -1: 0, 0: 0, 4: 6}),
        ("i = 0\nwhile i + 1 < len(s):\n    v += s[i + 1]\n    i += 1\nreturn v",
         {"": 0, "x": 0, "Aé": 364}),
        ("return s[-1]", {"": byte_bounds, "x": byte_bounds}),
        ("return s[0 - 1]", {"xy": byte_bounds}),
        ("return s[-9223372036854775808]", {"xyz": byte_bounds}),
        ("i = len(s)\nreturn s[i - 1]", {"": byte_bounds, "x": 120, "é": 169}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    v += s[i]\n    i += 1\nreturn v",
         {"": 0, "Aé": 429}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    v += s[i] + i\n    i += 1\nreturn v",
         {"": 0, "Aé": 432}),
        # Guard shields pre-statements (SPEC 12.4): the quote toggle sits
        # outside the comma `if`, so the predicate must become the count
        # tail; under a guard the toggle would never run on a quote byte.
        ("q = 0\nv = 0\ni = 0\nwhile i < len(s):\n    if s[i] == 34:\n"
         "        q = 1 - q\n    if s[i] == 44 and q == 0:\n        v += 1\n"
         "    i += 1\nreturn v",
         {"": 0, "a,b": 1, '"a,b",c': 1, 'a,"b,c",d': 2, ",,": 2}),
        # Outside-prefix sum folds to a conditional tail; the same body
        # inside the `if` keeps the guard. Both compute 4/6/8 for i>1.
        ("v = 0\ni = 0\nwhile i < n:\n    x = i * 2\n    if i > 1:\n"
         "        v += x\n    i += 1\nreturn v", {0: 0, 2: 0, 3: 4, 5: 18}),
        ("v = 0\ni = 0\nwhile i < n:\n    if i > 1:\n        x = i * 2\n"
         "        v += x\n    i += 1\nreturn v", {3: 4, 5: 18}),
        # Outside-prefix max stays an ordinary loop: `v += i` runs for
        # i < 2 before the guarded update is tested.
        ("v = 0\nbest = 0\ni = 0\nwhile i < n:\n    v += i\n"
         "    if i >= 2 and v > best:\n        best = v\n    i += 1\nreturn best",
         {0: 0, 1: 0, 3: 3, 5: 10}),
        # Descending border search: "ababab" matches at k=4 before the
        # k=2 division by zero is reached; "abcab" reaches k=2 and traps.
        # An ascending max scan would trap on "ababab" instead.
        ("size = len(s)\nk = size - 1\nwhile k > 0:\n    i = 0\n"
         "    while i < k and s[i] == s[size - k + i] and 10 // (k - 2) > 0:\n"
         "        i += 1\n    if i == k:\n        return k\n    k -= 1\nreturn 0",
         {"": 0, "ababab": 4, "abcab": "division by zero"}),
        # The trapping update precedes the trailing store; hoisting it
        # into a reduction tail would trap on the store (bounds) first.
        ("table = [0] * 257\nv = 0\ni = 0\nwhile i < 3:\n"
         "    v += 10 // i\n    table[300] = 1\n    i += 1\nreturn v",
         {0: "division by zero"}),
        # Sequential `v -= INT_MIN` traps on the first iteration; a
        # negated-sum fold would return a value instead.
        ("v = 0\ni = 0\nwhile i < 2:\n    if i == 0:\n"
         "        v -= -9223372036854775808\n    else:\n        v -= 1\n"
         "    i += 1\nreturn v", {0: overflow}),
        # `.abs()` must not add a trap at INT_MIN (the subtraction is
        # in range there), and `#s` has no `.abs()` method at all.
        ("v = n\nif n < 0:\n    v -= n\nelse:\n    v += n\nreturn v",
         {INT_MIN: 0, -5: 0, 5: 10}),
        ("v = 5\nif len(s) < 0:\n    v -= len(s)\nelse:\n    v += len(s)\n"
         "return v", {"AB": 7, "": 5}),
        # In a return, -n and n.abs() have the same overflow case.
        ("if n < 0:\n    return -n\nreturn n",
         {INT_MIN: overflow, INT_MIN + 1: INT_MAX, -3: 3, 0: 0, INT_MAX: INT_MAX}),
        ("size = len(s)\nif size < 0:\n    return -size\nreturn size", {"": 0, "é": 2}),
        # An adjacent temporary stays ahead of another trapping operand.
        ("v = 0\ni = 2\nd = s[i]\nv += 10 // (i - 2) + d\nreturn v",
         {"ab": byte_bounds, "abc": "division by zero"}),
        ("v = 0\nx = n * 2\nv += n * x\nreturn v", {0: 0, -3: 18, INT_MAX: overflow}),
        ("v = 1\nx = n + 1\nif x > v:\n    v = x\nreturn v",
         {INT_MIN: 1, 5: 6, INT_MAX: overflow}),
        ("if n == 10 or n == 2 or n == 3:\n    return 1\nreturn 0",
         {INT_MIN: 0, 2: 1, 3: 1, 10: 1, INT_MAX: 0}),
        # A byte element read after its loop keeps its last value; a
        # stored-to element stays a plain counted-loop variable.
        ("i = 0\nwhile i < len(s):\n    x = s[i]\n    i += 1\nreturn x",
         {"AB": 66, "": 0}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i]\n    x = x + 1\n"
         "    v = x\n    i += 1\nreturn v", {"AB": 67}),
        # A guard reads the old value before its prefix can assign a new one.
        ("v = 0\ni = 0\nwhile i < len(s):\n    if x > 0:\n"
         "        x = s[i]\n        v += 1\n    i += 1\nreturn v", {"": 0, "ab": 0}),
        # After nested rewrites, the outer `i` is still an index. A max
        # assignment in a nested body still requires a mutable `b`.
        ("v = 0\ni = 0\nwhile i < len(s):\n    j = 0\n    while j < len(s):\n"
         "        k = 0\n        while k < len(s):\n            v += i + s[k]\n"
         "            k += 1\n        j += 1\n    i += 1\nreturn v",
         {"": 0, "ab": 784, "A": 65}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    b = s[i]\n    j = 0\n"
         "    while j < len(s):\n        if s[j] > b:\n            b = s[j]\n"
         "        j += 1\n    v += b\n    i += 1\nreturn v",
         {"": 0, "ab": 196, "ba": 196}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    b = s[i]\n    j = 0\n"
         "    while j < len(s):\n        k = 0\n        while k < len(s):\n"
         "            b = s[k]\n            k += 1\n        j += 1\n    v += b\n"
         "    i += 1\nreturn v", {"ab": 196, "ba": 194}),
        # Clause variables and prefix variables read in the return
        # expression keep their last-iteration values.
        ("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i]\n    v += x + i\n"
         "    i += 1\nreturn v + x", {"AB": 198, "": 0}),
        ("v = 0\ni = 0\nwhile i < n:\n    y = i + 1\n    x = y * 2\n"
         "    v += x\n    i += 1\nreturn v + x", {3: 18, 0: 0}),
        # A materialized accumulator read in its own loop's guard
        # keeps the sequential values (2 per outer iteration).
        ("v = 0\ni = 0\nwhile i < n:\n    a = 0\n    j = 0\n"
         "    while j < 4:\n        if a < 2:\n            a += 1\n"
         "        j += 1\n    v += a\n    i += 1\nreturn v",
         {1: 2, 3: 6}),
        # A prefix store to the accumulator is not the matched update.
        ("v = 0\ni = 0\nwhile i < n:\n    v += 2\n    v += i\n"
         "    i += 1\nreturn v", {3: 9, 0: 0}),
        # A large count seed must trap overflow at the crossing
        # iteration, not division by zero in a later body.
        ("v = 9223372036854775806\ni = 0\nwhile i < 4:\n"
         "    x = 10 // (2 - i)\n    v += 1\n    i += 1\nreturn v",
         {0: overflow}),
        # Substituting a reduction behind a trapping left operand or
        # an untaken ternary branch would move/drop its trap; the
        # loop's division by zero comes first in both shapes.
        ("table = [0] * 257\nv = 0\ni = 0\nwhile i < 3:\n"
         "    x = 10 // (i - 1)\n    v += x\n    i += 1\n"
         "return table[300] + v", {0: "division by zero"}),
        ("v = 0\ni = 0\nwhile i < 3:\n    x = 10 // (i - 1)\n    v += x\n"
         "    i += 1\nif n > 0:\n    return v\nreturn 7",
         {0: "division by zero"}),
        ("v = 0\ni = 0\nwhile i < n:\n    v += i\n    i += 1\n"
         "if n > 2:\n    return v\nreturn 0", {5: 10, 0: 0}),
        # Only an adjacent, in-range, literal zero store is redundant.
        (table + "table[2] = 0\ntable[2] += 5\nreturn table[2]", {0: 5}),
        (table + "table[0] = 5\ntable[0] = 0\nreturn table[0]", {0: 0}),
        (table + "table[257] = 0\nreturn table[0]", {0: bounds}),
        # A byte temporary must retain its last value if read after
        # the loop, including an increment performed inside the body.
        ("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i] - 48\n"
         "    v += x\n    i += 1\nreturn v", {"": 0, "AB": 35, "0": 0}),
        ("i = 0\nwhile i < len(s):\n    x = s[i] - 48\n    i += 1\n"
         "return x", {"": 0, "AB": 18}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i] - 48\n"
         "    x = x + 1\n    v = x\n    i += 1\nreturn v", {"AB": 19}),
        # Reads of x must see the result of the loop's last store,
        # on either side of the accumulator and with multiple uses.
        ("x = 0\ny = 0\ni = 0\nwhile i < len(s):\n    x += s[i]\n"
         "    y += i * i\n    i += 1\nreturn len(s) * y - x * x",
         {"": 0, "AB": -17159}),
        ("x = 0\ny = 0\ni = 0\nwhile i < len(s):\n    x += s[i]\n"
         "    y += i * i\n    i += 1\nreturn x * x + len(s) * y",
         {"": 0, "AB": 17163}),
        ("x = 0\ny = 0\ni = 0\nwhile i < len(s):\n    x += s[i]\n"
         "    y += i * i\n    i += 1\nreturn y * y - x * x",
         {"": 0, "AB": -17160}),
        ("x = 0\ny = 0\ni = 0\nwhile i < len(s):\n    x += s[i]\n"
         "    y += i * i\n    i += 1\nreturn x + y", {"AB": 132}),
        # A trailing reset must not move ahead of a nested assignment.
        ("i = 0\nwhile i < len(s):\n    x = s[i] - 48\n    i += 1\n"
         "x = 5\nreturn x", {"": 5, "AB": 5}),
        ("if n > 1:\n    x = n\nx = 0\nreturn x", {0: 0, 2: 0}),
        ("size = len(s)\ny = 5\nreturn y", {"AB": 5}),
        ("Y = 2\nY += n\nreturn Y", {3: 5}),
    ]
    kernels, arms, probes = [], [], []
    for src, expected in cases:
        task, arg = ("edit", "s") if isinstance(next(iter(expected)), str) else ("zeros", "n")
        nodes = ast.parse(src).body
        for tree in (nodes, adapter.rewrite_tree(nodes, task)):
            i = len(kernels)
            kernels.append(adapter.Emitter(task, tree).render(i))
            arms.append(f"    {i} {{ q{i}({arg}) }}")
            probes.extend((i, value, want) for value, want in expected.items())
    program = (
        "module generic_probe\nuse std.env (ArgView as Arg, arg_view)\nuse std.io (println)\n\n"
        + "\n\n".join(kernels)
        + "\n\nfn main() io -> Unit {\n"
        "  let selector = arg_view(1usize) else { return }\n"
        "  let s = arg_view(2usize) else { return }\n"
        "  let n = s.parse_int().unwrap_or(0)\n"
        "  let answer = match selector.parse_int().unwrap_or(-1) {\n"
        + "\n".join(arms)
        + '\n    _ { return }\n  }\n  println("{answer}")\n}\n'
    )
    folder = work / "generic"
    folder.mkdir(parents=True, exist_ok=True)
    source = folder / "generic_probe.swt"
    source.write_text(program)
    run_checked([compiler, "fmt", "--check", "--no-cache", source], folder, env, 60, "generic fmt")
    run_checked([compiler, "check", source, "--forbid-unsafe", "--no-cache", "--human"],
                folder, env, 60, "generic check")
    binary = folder / "generic_probe"
    run_checked([compiler, "build", source, "--release", "--strip", "--forbid-unsafe",
                 "--no-cache", "-o", binary], folder, env, 180, "generic build")
    for i, value, want in probes:
        result = subprocess.run([binary, str(i), str(value)], cwd=folder, env=env,
                                capture_output=True, text=True, timeout=10)
        if isinstance(want, str):
            ok = (result.returncode == 101 and not result.stdout
                  and result.stderr.startswith(f"panic: {want} at "))
        else:
            ok = result.returncode == 0 and not result.stderr and result.stdout == f"{want}\n"
        if not ok:
            fail(f"{kernels[i]} input={value!r} expected={want!r} got {result}")
    print(f"generic original/rewritten tree probes: {len(probes)} passed", flush=True)


def launch_inputs(args, env, channel):
    """Use the pinned collector's input delivery without inheriting the host environment."""
    from evaluation.matched.catalogue import deliver

    if channel not in ("argv", "stdin", "env"):
        fail(f"unknown input channel: {channel!r}")
    argv, data, extra = deliver(channel, args)
    options = dict(input=data) if data else dict(stdin=subprocess.DEVNULL)
    options["env"] = {**env, **extra} if extra else env
    return argv, options


def verify_official(binary, folder, env, *, tool_args=(), channel="argv"):
    """Verify the same pinned batches for standalone and interpreted suites."""
    from evaluation.matched import run as upstream_run
    from evaluation.matched.catalogue.check import batches, compare

    total = bad = launches = 0
    started = time.monotonic()
    run_env = {**env, **upstream_run.ENV}
    for extra, (label, checks, size, sha) in enumerate(BATCHES):
        answers = mismatches = count = 0
        trials = list(batches(bool(extra)))
        content = [[i, task, inputs, want.decode()] for i, task, inputs, want, _ in trials]
        if len(trials) != checks or digest(json.dumps(content, separators=(",", ":")).encode()) != sha:
            fail(f"changed Edition 10 inputs or answers: {label}")
        for index, task, inputs, want, timeout in trials:
            argv, options = launch_inputs([str(index), *inputs], run_env, channel)
            try:
                process = subprocess.run(
                    [str(binary), *tool_args, *argv], cwd=folder, **options,
                    capture_output=True, timeout=timeout)
                problem = compare(task, index, inputs, want, process)
            except subprocess.TimeoutExpired:
                problem = f"TIMEOUT q{index} {task} after {timeout}s"
            count += 1
            answers += len(inputs)
            if problem:
                mismatches += 1
                print(problem, flush=True)
        if answers != size:
            fail(f"unexpected {label} answer count: {answers}")
        print(f"official {label}: launches={count} answers={answers} mismatches={mismatches}",
              flush=True)
        launches += count
        total += answers
        bad += mismatches
    elapsed = time.monotonic() - started
    print(f"official total: launches={launches} answers={total} mismatches={bad} "
          f"seconds={elapsed:.2f}", flush=True)
    if total != TOTAL_ANSWERS or bad:
        fail(f"official verification failed: answers={total} mismatches={bad}")
    return launches, total


def verify_heap_budget(source, compiler, work, env):
    """Check every successful launch, including argv, parsing and output."""
    folder = work / "heap"
    folder.mkdir()
    entry = "fn main() io fails IoError -> Unit {"
    if source.count(entry) != 1:
        fail("unexpected suite entry for heap check")
    # Keep the kernels and driver intact. Check after all driver locals drop.
    # With no selector, deliberately allocate a copy of argv[0] to prove
    # the same counter and assertion can detect a single temporary.
    instrumented = source.replace("module suite\n", "module suite\nuse std.rt (heap_alloc_count)\n")
    instrumented = instrumented.replace(entry, entry.replace("main", "run_suite"))
    instrumented += """
fn main() io fails IoError -> Unit {
  if arg_count() == 1usize {
    let name = arg_view(0usize) else { panic("missing program name") }
    assert name.to_string().len() > 0usize
  }
  run_suite()?
  if heap_alloc_count() != 0u64 { panic("unexpected heap allocation") }
}
"""
    src = folder / "suite.swt"
    src.write_text(instrumented)
    binary = folder / "suite"
    run_checked([compiler, "build", src, "--release", "--strip", "--forbid-unsafe",
                 "--no-cache", "-o", binary], folder, env, 180, "heap budget build")
    control = subprocess.run([binary], cwd=folder, env=env, capture_output=True, timeout=10)
    if (control.returncode != 101 or control.stdout
            or not control.stderr.startswith(b"panic: unexpected heap allocation at ")):
        fail(f"heap control did not detect a temporary: {control}")
    launches, total = verify_official(binary, folder, env)
    print(f"heap budget: {launches} launches, {total} answers, 0 Sweat heap allocations; "
          "allocating control detected", flush=True)


def inputs_for(task, numeric):
    if numeric:
        values = list(NUM_BASE) + list(NUM_EXTRA.get(task, []))
        if task == "trailing":
            values = [value for value in values if value != 0]
        if task == "inverse":
            values = [value for value in values if 1 <= value <= 1008 and value % 1009 != 0]
        raw = [str(value) for value in values]
    else:
        raw = list(STR_COMMON) + list(STR_EXTRA.get(task, []))
    result, seen = [], set()
    for value in raw:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def run_edge(binary, args, env, timeout=10):
    try:
        process = subprocess.run(
            [str(binary), *args], cwd=binary.parent, env=env,
            input=b"", capture_output=True, timeout=timeout)
        return process.returncode, process.stdout, process.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT", b"", b""


def panic_signature(stderr):
    # The new source is on different lines, and ArgView.index delegates to
    # byte_at. Compare the precise failure kind and the originating kernel.
    msg = re.match(rb"panic: (.+?) at [^\n]+:\d+ in \w+\n", stderr)
    kernel = re.search(rb"^  #\d+ (q\d+) \(", stderr, re.M)
    if not msg or not kernel:
        return None
    reason = msg[1].replace(b"ArgView.byte_at ", b"String.byte_at ")
    return reason, kernel[1]


def same_result(new, baseline):
    rcn, outn, errn = new
    rcb, outb, errb = baseline
    if rcn != rcb or outn != outb:
        return False
    if rcn == 0:
        return errn == errb == b""
    if rcn != 101:
        return False
    signature = panic_signature(errn)
    return signature is not None and signature == panic_signature(errb)


def verify_edge_differential(new_binary, baseline_binary, env):
    from evaluation.matched.cases import NUMERIC, TASKS

    # Keep the fingerprint independent of source paths, line numbers and
    # ASLR. A successful comparison includes exact output or the checked
    # panic reason and kernel. Record both drivers' output on buffered panics.
    observations = hashlib.sha256()

    def record(args, result):
        status, out, err = result
        sig = panic_signature(err) if status == 101 else None
        row = [args, status, out.hex(), [s.hex() for s in sig] if sig else None]
        observations.update((json.dumps(row, separators=(",", ":")) + "\n").encode())

    cases = traps = timeouts = mismatches = 0
    for index, task in enumerate(TASKS):
        for value in inputs_for(task, task in NUMERIC):
            args = [str(index), value]
            new = run_edge(new_binary, args, env)
            base = run_edge(baseline_binary, args, env)
            record(args, new)
            cases += 1
            if new[0] == "TIMEOUT" or base[0] == "TIMEOUT":
                timeouts += 1
            if new[0] != 0:
                traps += 1
            if not same_result(new, base):
                mismatches += 1
                if mismatches <= 20:
                    print(f"EDGE MISMATCH q{index} {task} input={value!r} "
                          f"new={new!r} base={base!r}", flush=True)
    driver_bad = 0
    for args in DRIVER_CASES:
        new = run_edge(new_binary, args, env)
        base = run_edge(baseline_binary, args, env)
        record(args, new)
        if not same_result(new, base):
            driver_bad += 1
            print(f"DRIVER MISMATCH args={args!r} new={new!r} base={base!r}",
                  flush=True)
    print(f"edge differential: cases={cases} launches={2 * (cases + len(DRIVER_CASES))} "
          f"traps={traps} timeouts={timeouts} mismatches={mismatches} "
          f"driver_cases={len(DRIVER_CASES)} driver_mismatches={driver_bad}", flush=True)
    if (cases, traps, len(DRIVER_CASES)) != (5675, 304, 15):
        fail(f"changed differential coverage: cases={cases} traps={traps} drivers={len(DRIVER_CASES)}")
    if timeouts or mismatches or driver_bad:
        fail(f"edge differential failed: timeouts={timeouts} mismatches={mismatches} "
             f"driver_mismatches={driver_bad}")
    # A process-wide panic can discard a partially filled StackBufWriter.
    # Keep this behavior visible and separate from exact-output comparisons.
    for task, first, last, prefix, reason in (
            ("root", "3", str(INT_MAX), b"1\n", b"integer overflow"),
            ("coins", "0", "257", b"0\n", b"index out of bounds"),
            ("edit", "a", "a" * 514, b"1\n", b"index out of bounds")):
        index = str(list(TASKS).index(task))
        args = [index, first, last]
        for binary, expected in ((new_binary, b""), (baseline_binary, prefix)):
            rc, out, err = run_edge(binary, args, env)
            record(args, (rc, out, err))
            if (rc, out, panic_signature(err)) != (101, expected, (reason, f"q{index}".encode())):
                fail(f"unexpected buffered panic for {task}: {binary} {rc} {out!r} {err!r}")
    print("multi-input panics: 3 matching traps; only baseline flushed the earlier line")
    if observations.hexdigest() != EDGE_SHA256:
        fail(f"changed edge inputs or results: {observations.hexdigest()}")
    return dict(cases=cases, traps=traps, driver_cases=len(DRIVER_CASES),
                buffered_panics=3, mismatches=mismatches, timeouts=timeouts,
                observations_sha256=observations.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--index", type=Path, required=True,
                        help="Language Index source root (read-only)")
    parser.add_argument("--compiler", type=Path, required=True,
                        help="Sweat compiler executable")
    parser.add_argument("--archive", type=Path,
                        help="optional canonical tree-ranges.swt or archive containing it")
    parser.add_argument("--work-dir", type=Path,
                        help="private work directory (default: a fresh temp directory)")
    options = parser.parse_args()

    compiler = options.compiler.resolve()
    if not compiler.is_file():
        fail(f"missing compiler {compiler}")
    index = options.index.resolve()
    if not (index / "evaluation/matched/emit.py").is_file():
        fail(f"{index} is not a Language Index source root")

    if options.work_dir is not None:
        work = options.work_dir.resolve()
        if work.is_relative_to(index) or (work.exists() and any(work.iterdir())):
            fail("choose an empty work directory outside the Language Index checkout")
        work.mkdir(parents=True, exist_ok=True)
        temporary = None
    else:
        temporary = tempfile.TemporaryDirectory(prefix="sweat-index-verify-")
        work = Path(temporary.name)
    try:
        env = work_environment(work)
        adapter = load_adapter(index)
        source = verify_interface_and_source(adapter, options.archive, compiler)
        new_binary, new_folder = build_new(adapter, compiler, work, env)
        verify_generic_probes(adapter, compiler, work, env)
        baseline_binary, _ = build_baseline(compiler, work, env)
        verify_official(new_binary, new_folder, env)
        verify_heap_budget(source, compiler, work, env)
        verify_edge_differential(new_binary, baseline_binary, env)
        print(f"ALL CHECKS PASSED (work={work})", flush=True)
    finally:
        if temporary is not None:
            temporary.cleanup()


if __name__ == "__main__":
    main()
