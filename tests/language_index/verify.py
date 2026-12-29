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

Checks: interface and release pins, attribution, exact canonical
source bytes (always by length/SHA-256 and byte-for-byte when --archive is
given), 96-kernel/driver structure and rule counts, fmt --check,
check --forbid-unsafe, adapter.build(), original, rewritten and dispatch trees,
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
EDITION = 17
EXPECTED_BYTES = 4491
EXPECTED_SHA256 = "62e7f232a63d1fc3c71d35040ed4fd2ae6db2c0e10b5ac2653d0df70bfb5dba0"
BASELINE_SHA256 = "fefa27da8c9a34e462b281cbf1c0331f1562b1fdb55127b8ec2e929a77872937"
BASELINE_BINARY = "fd52bdb70a7f0531cd4ff061da14dfec72eef1f8ae466f6926a3683e9c6c9410"
# Cross-checked with the published Sweat 1.2.8 executable as well as a
# recompilation. A compiler regression could otherwise affect both builds.
EDGE_SHA256 = "626c2df1e0618e26295aa97903488c4816732b80478deff7c6ce043718208afe"
# emit.body reads the first 48 trees from field/programs/*/main.c.
FIELD_SHA256 = "46beb68dfa94b02dba06d51626636e87516df33c8e5e4343e99160f9a2d52552"
# Pin the tree translator, oracle and extra cases even when running without
# the timing archive. Paths are relative to evaluation/matched/.
UPSTREAM = {
    "../field/cases.py": "6e023b936b19ba7fcde8d9c296e61ecfc07e5880eb2e935d3c944b939a5f1d80",
    "cases.py": "f50200fe0d8c241ae38ef1dc726022cdfe6d75ce168bbcdcd7383103139dda46",
    "programs.py": "7c61e226e1259877575b1133b7e3045bc755e282d66497ee5d8080d1250330c0",
    "emit.py": "523ad60e6d3c7e8d93f735fb0790fc0341a2939d7309c2e331c894a914fe58f1",
    "run.py": "fccbf6a959f59b40ed00e41165dd25b69862fa6d729e9347bd33b2a6c35aec09",
    "correctness.py": "6a56b6de06a08cccf75c22bf27163e36b0629715c6bc35c70db9a883ffec5276",
    "catalogue/__init__.py": "97207f6d9f1db2abab0e9ba155cf014fab1b4fcd671d3b43376fe408e196fb5d",
    "catalogue/check.py": "ec58dbd5e166b5e433a1dbd3be701cfc5c44c7c703b94059db7f2ab36f6b7acc",
    "catalogue/sweat.py": "70cad82f143805f4c3801f0fe844a8cc136d4fac4b65ea359d664718c3c8d7de",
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
        fail(f"field program names or contents differ from Edition {EDITION}")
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
    """Recover the full measured lines and the backtrace map from the source."""
    from evaluation.matched.cases import NUMERIC, TASKS

    marker = "fn main() io fails IoError -> Unit {"
    if text.count(marker) != 1:
        fail("reference driver marker missing")
    prefix, driver = text.split(marker)
    lines = prefix.splitlines()
    tasks = list(TASKS)
    header = "\n".join(lines[:4])
    kernels, frames = {}, {}
    signatures = {"dispatch run_num(selector, n) -> v {": "run_num",
                  "dispatch run_txt(selector, s: ArgView) -> v {": "run_txt"}
    owner = group_keys = None
    group_pos = 0
    seen = []
    for lineno, line in enumerate(lines[4:], 5):
        if owner is None:
            if not line:
                continue
            if not seen and re.fullmatch(r"const MOD\d*: Int = [1-9]\d{3,}", line):
                continue
            if line not in signatures or signatures[line] in seen:
                fail(f"unexpected dispatch declaration at {lineno}")
            owner = signatures[line]
            seen.append(owner)
            started = fallback = False
            continue
        if group_keys is not None:
            if line == "  }":
                if group_pos != len(group_keys):
                    fail(f"short arm range at {lineno}")
                group_keys = None
                continue
            if not re.fullmatch(r"    \S.*", line) or group_pos >= len(group_keys):
                fail(f"invalid ranged arm at {lineno}")
            key, arm = group_keys[group_pos], line[4:]
            group_pos += 1
        elif fallback:
            if line != "}":
                fail(f"expected dispatch end at {lineno}")
            owner = None
            continue
        elif not started and re.fullmatch(r"  digits of [a-zA-Z_]\w*", line):
            continue
        elif not started and line.startswith(("  var ", "  each ", "  stream ", "  view ", "  span ")):
            continue
        elif line == "  _ 0":
            fallback = True
            continue
        elif match := re.fullmatch(r"  (\d+(?:\.\.=\d+)?(?:, \d+(?:\.\.=\d+)?)*) \{", line):
            parsed = []
            for part in match[1].split(", "):
                if "..=" in part:
                    lo, hi = map(int, part.split("..="))
                    if lo >= hi or hi >= OFFICIAL_TASKS:
                        fail(f"invalid arm range at {lineno}")
                    parsed.extend(range(lo, hi + 1))
                else:
                    val = int(part)
                    if val >= OFFICIAL_TASKS:
                        fail(f"invalid arm range at {lineno}")
                    parsed.append(val)
            if len(parsed) < 2 or any(a >= b for a, b in zip(parsed, parsed[1:])):
                fail(f"invalid arm range at {lineno}")
            group_keys, group_pos = parsed, 0
            started = True
            continue
        elif match := re.fullmatch(r"  (\d+) \S.*", line):
            key, arm = int(match[1]), line[2:]
        else:
            fail(f"unexpected line in {owner} at {lineno}")
        started = True
        if (key in kernels or key >= len(tasks)
                or (tasks[key] in NUMERIC) != (owner == "run_num")):
            fail(f"invalid or duplicate {owner} key {key} at {lineno}")
        kernels[key] = arm
        frames[owner.encode(), lineno] = f"q{key}".encode()
    if owner or group_keys is not None or seen != list(signatures.values()) or set(kernels) != set(range(OFFICIAL_TASKS)):
        fail(f"incomplete dispatch: {len(kernels)} kernels")
    return header, kernels, (marker + driver).rstrip("\n"), frames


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
    header, ref_kernels, ref_driver, _ = parse_reference(source)
    if header != adapter.HEAD or ref_driver != adapter.driver():
        fail("source header or driver differs from the adapter")
    for index, task in enumerate(TASKS):
        kernel = kernels[task]
        if kernel != ref_kernels[index]:
            fail(f"kernel q{index} {task} must account for the entire arm")
        if source.count(kernel) != 1:
            fail(f"kernel q{index} {task} must appear exactly once")

    if archive is not None:
        reference = read_reference(archive)
        if data != reference:
            fail("generated suite.swt differs from reference archive bytes")
        print(f"reference archive: exact bytes and all 96 kernels match ({archive})", flush=True)

    for token in ("use std.env (arg_count, arg_view, ArgView)",
                  "use std.io (StackBufWriter)"):
        if token not in source:
            fail(f"missing header line: {token}")
    for token in ("unsafe", "extern", "libc", "std.ffi", "std.net", "vtable", "vlength"):
        if token in source:
            fail(f"forbidden token in emitted source: {token}")

    kernel_texts = list(kernels.values())
    num_kernels = [kernels[t] for t in TASKS if t in NUMERIC]
    txt_kernels = [kernels[t] for t in TASKS if t not in NUMERIC]
    for name, number in re.findall(r"^const (MOD\d*): Int = (\d+)$", source, re.MULTILINE):
        uses = sum(bool(re.search(rf"(?:%=?|\bmod ){name}\b", k)) for k in kernel_texts)
        if uses < 3 or int(number) > (1 << 63) - 1:
            fail(f"invalid shared modulus {name}={number} in {uses} arms")
    # Audit every dispatch's view, span, and mapped stream transform against
    # THAT dispatch's own kernels (expanding dependent views like within -> sq <= n).
    sec_num, sec_txt = source.split("dispatch run_txt(selector, s: ArgView) -> v {")
    sec_txt = sec_txt.split("fn main()")[0]
    table_aliases = {}
    for section, own_kernels in ((sec_num, num_kernels), (sec_txt, txt_kernels)):
        dep_views = dict(re.findall(r"^  view (\w+) = (.+)$", section, re.MULTILINE))
        for k_v, v_v in dep_views.items():
            if v_v.startswith("table["):
                table_aliases[k_v] = v_v
        for slots_s, expr_s in re.findall(r"^  stream \[([^\]]+)\] = (table\[[^\]]+\]|s - \d+)$",
                                          section, re.MULTILINE):
            names = [s.strip() for s in slots_s.split(",") if s.strip() != "_"]
            uses = sum(any(re.search(rf"\b{n}\b", k) for n in names) for k in own_kernels)
            if uses < 3:
                fail(f"mapped stream [{slots_s}] = {expr_s} used by only {uses} kernels")
            if expr_s.startswith("table["):
                for n in names:
                    table_aliases[n] = expr_s
        expanded_own = [re.sub(r"\b\w+\b", lambda m: dep_views.get(m[0], m[0]), k) for k in own_kernels]
        for kind, alias in re.findall(r"^  (view|span) (\w+) = ", section, re.MULTILINE):
            mentions = sum(bool(re.search(rf"\b{alias}\b", k) or re.search(rf"\b{alias}\b", ek))
                           for k, ek in zip(own_kernels, expanded_own))
            if mentions < 3:
                fail(f"{kind} {alias} used by only {mentions} kernels")
    expanded = [re.sub(r"\b\w+\b", lambda m: table_aliases.get(m[0], m[0]), k) for k in kernel_texts]
    for kernel in kernel_texts:
        if re.search(r"\b(?:vn|vs|vtable|vlength)\b", kernel):
            fail(f"legacy v-prefixed token in kernel: {kernel[:80]}")
    counts = {
        "for": sum(len(re.findall(r"\bfor\b", k)) for k in kernel_texts),
        "while": sum(len(re.findall(r"\bwhile\b", k)) for k in kernel_texts),
        "find": sum(len(re.findall(r"\bfind\b", k)) for k in kernel_texts),
        "chain": sum(len(re.findall(r"\bchain\b", k)) for k in kernel_texts),
        "steps": sum(len(re.findall(r"\bsteps\b", k)) for k in kernel_texts),
        "projected hits": sum("find" in k and " -> " in k for k in kernel_texts),
        "window positions": sum(len(re.findall(r"\bat (?:\d+:|\w+=)", k)) for k in kernel_texts),
        "scaled products": sum("product " in k and (" over " in k or " mod " in k) for k in kernel_texts),
        "scaled sums": sum("sum " in k and (" over " in k or " mod " in k) for k in kernel_texts),
        "packed scans": sum(bool(re.search(r"\bpack(?:\.\w+)? \d+ mod ", k)) for k in kernel_texts),
        "bisect": sum(len(re.findall(r"\bbisect\b", k)) for k in kernel_texts),
        "digit clauses": sum(len(re.findall(r"\b(?:for|sum|pack|count) (?:bits|digits|quotients|primes|ratio)\b", k))
                             for k in kernel_texts),
        "division counts": sum(len(re.findall(r"\bsteps(?:\(-?\d+\)| \d+)?(?: exact)? divisions(?:\(\d+\)| \d+)", k))
                               for k in kernel_texts),
        "digit defaults": source.count("  digits of "),
        "method reductions": sum(len(re.findall(r"\b(?:sum|product|max|min|pack)\.(?:square|abs|zigzag)\b", k))
                                 for k in kernel_texts),
        "relative pairs": sum(len(re.findall(r"\b(?:before|after|suffix|prefix|wrap)\b", k)) for k in kernel_texts),
        "stream scans": sum(len(re.findall(r"\b(?:sums|balance|rolling|diff|peaks|mins|runs|skip|toggle)\b", k))
                            for k in kernel_texts),
        "exclusive prefixes": sum(" exclusive sum" in k for k in kernel_texts),
        "arg extrema": sum(len(re.findall(r"\barg(?:min|max)\b", k)) for k in kernel_texts),
        "numeric predicates": sum(len(re.findall(r"\bflag ", k)) for k in kernel_texts),
        "divisibility tests": sum(k.count(" divides ") for k in kernel_texts),
        "dp and folds": sum(len(re.findall(r"\b(?:memo|grid|fold)\b", k)) for k in kernel_texts),
        "table helpers": sum(len(re.findall(r"\b(?:fill|replace|insert|ends)\b", k)) for k in kernel_texts),
        "fit clauses": sum(len(re.findall(r"\bfit\b", k)) for k in kernel_texts),
        "every clauses": sum(len(re.findall(r"\bevery\b", k)) for k in kernel_texts),
        "when guards": sum(len(re.findall(r"\bwhen\b", k)) for k in kernel_texts),
        "power ops": sum(len(re.findall(r"\bpower\b", k)) for k in kernel_texts),
        "views": source.count("  view "),
        "windows": source.count("  stream "),
        "mapped windows": len(re.findall(r"^  stream \[[^\]]+\] = (?:table\[|s - )", source, re.MULTILINE)),
        "spans": source.count("  span "),
        "zero locals": sum(k.count("var ") for k in kernel_texts),
        "shared tables": source.count("table[257]"),
        "arms with table": sum(("table[" in ek or any(w in k for w in ("memo", "grid", "fill", "insert")))
                               for k, ek in zip(kernel_texts, expanded)),
        "else if": sum(k.count("else if") for k in kernel_texts),
        "postfix updates": sum(len(re.findall(r"(?:\+\+|--)", k)) for k in kernel_texts),
    }
    expected_counts = {
        "for": 9, "while": 5, "find": 8, "chain": 3, "steps": 6,
        "projected hits": 1, "window positions": 1, "scaled products": 3, "scaled sums": 3,
        "packed scans": 4, "bisect": 2, "digit clauses": 7, "division counts": 2,
        "digit defaults": 1, "method reductions": 6, "relative pairs": 8,
        "stream scans": 24, "exclusive prefixes": 2, "arg extrema": 2,
        "numeric predicates": 6, "divisibility tests": 3, "dp and folds": 10,
        "table helpers": 4, "fit clauses": 4, "every clauses": 2, "when guards": 3,
        "power ops": 1, "views": 7, "windows": 6, "mapped windows": 3, "spans": 3,
        "zero locals": 2, "shared tables": 2, "arms with table": 12, "else if": 0,
        "postfix updates": 8,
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
    checked = run_checked([compiler, "check", source, "--forbid-unsafe", "--no-cache", "--human"],
                          folder, env, 60, "check --forbid-unsafe")
    if checked.stderr or "warning[" in checked.stdout:
        fail(f"diagnostics in generated source: {checked.stdout}{checked.stderr}")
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
    baseline_text = source.read_text()
    baseline_frames = (parse_reference(baseline_text)[3]
                       if "dispatch run_num(selector, n) -> v {" in baseline_text else None)
    print(f"baseline build: {binary} ({binary.stat().st_size} bytes)", flush=True)
    return binary, folder, baseline_frames


def verify_generic_probes(adapter, compiler, work, env):
    """Check all three forms of each synthetic tree with optimizations on and off."""
    bounds, overflow = "index out of bounds", "integer overflow"
    byte_bounds = "ArgView.byte_at out of bounds"
    table = "table = [0] * 257\n"
    nested_search = ("j = n\ni = 0\nwhile i < 2:\n    k = {}\n    while k < 1:\n"
                     "        j = 0\n        while j < 2 and j <= i:\n            j += 1\n"
                     "        if j == 2:\n            return 1\n        k += 1\n"
                     "    i += 1\nreturn 0")
    descending = ("k = n\nwhile k > {}:\n    if k == 2:\n        return k\n"
                  "    k -= 1\nreturn 99")
    cases = [
        ("if n > 0:\n    i = 0\n    while i < n:\n        x = 1\n        i += 1\n"
         "else:\n    x = i\nreturn x", {0: 0, 3: 1}),
        ("if n > 0:\n    x = i\ni = 0\nwhile i < n:\n    i += 1\nreturn x", {0: 0, 3: 0}),
        # Dropping an unused loop index must preserve earlier zero reads,
        # even alongside two arms that could otherwise share a nonzero k.
        ("v = k\nk = 0\nwhile k < len(s):\n    x = s[k]\n    v += x\n    k += 1\nreturn v",
         {"": 0, "ab": 195}),
        ("k = 5\nreturn k", {"": 5, "abc": 5}),
        ("k = 5\nreturn k + 1", {"": 6, "abc": 6}),
        ("v = len(s)\nif v > 0:\n    if s[0] == 65:\n        return 7\nreturn v",
         {"": 0, "A": 7, "abc": 3}),
        ("v = 0\ni = 0\nwhile i < size:\n    v += s[i]\n    i += 1\nsize = len(s)\nreturn v",
         {"": 0, "abc": 0}),
        ("j = 9\nv = 0\ni = 0\nwhile i < n:\n    j = 0\n"
         "    while j < 2 and n > 0:\n        j += 1\n    if j == 2:\n"
         "        v += 1\n    i += 1\nreturn v + j", {0: 9, 1: 3, 3: 5}),
        ("z = 0\nk = 0\nwhile k < 2:\n    v = 0\n    i = 0\n    while i < n:\n"
         "        j = 0\n        while j < 2 and n > 0:\n            j += 1\n"
         "        if j == 2:\n            v += 1\n        i += 1\n"
         "    z += v + j\n    k += 1\nreturn z", {0: 0, 1: 6, 3: 10}),
        (nested_search.format("j"), {-1: 0, 0: 0, 1: 0}),
        (nested_search.format("0 // (1 - j)"),
         {0: "division by zero", 1: "division by zero", INT_MIN: overflow}),
        (descending.format("-2"), {-2: 99, 1: 99, 3: 2}),
        (descending.format("(k + 1) // 2"), {1: 99, 3: 2, INT_MAX: overflow}),
        ("v = 0\nb = 1\ni = 0\nwhile i < n:\n    t = v + b\n    v = b\n"
         "    b = t\n    i += 1\nreturn v", {0: 0, 1: 1, 5: 5, 92: overflow}),
        # The counter can be the result even when the rotation still
        # has to run for its checked arithmetic.
        ("a = 0\nb = 1\ni = 0\nwhile i < n:\n    t = (a + b) % 1000003\n"
         "    a = b\n    b = t\n    i += 1\nreturn i", {-1: 0, 0: 0, 1: 1, 9: 9}),
        ("v = 0\nb = 1\ni = 1\nwhile i < n:\n    if i > 1:\n        t = v + b\n"
         "        v = b\n        b = t\n    i += 1\nreturn i", {0: 1, 2: 2, 5: 5, 94: overflow}),
        ("v = 0\nb = 1\ni = 0\nwhile i < len(s) and s[i] != 65:\n    t = v + b\n"
         "    v = b\n    b = t\n    i += 1\nreturn i", {"": 0, "A": 0, "xxA": 2, "BCD": 3}),
        ("v = 0\nb = 1\ni = 0\nwhile i < n:\n    if i > 0:\n        t = v + b\n"
         "        v = b\n        b = t\n    i += 1\nreturn v", {0: 0, 1: 0, 5: 3, 93: overflow}),
        ("v = 0\nb = 1\ni = 0\nwhile i < n:\n    if i > 0:\n        v += 2\n    else:\n"
         "        t = v + b\n        v = b\n        b = t\n    i += 1\nreturn v",
         {0: 0, 1: 1, 5: 9}),
        ("v = 0\nb = 1\nx = n\nwhile x > 0:\n    t = v + b + x % 2\n"
         "    v = b\n    b = t\n    x //= 2\nreturn v", {-1: 0, 0: 0, 3: 2, 7: 4, 19: 10}),
        ("v = 2\nif n < 4:\n    v += 1\n    if n == 0:\n        v = 7\n"
         "else:\n    v *= 3\nreturn v", {-1: 3, 0: 7, 4: 6}),
        ("v = 2\nif n < 4:\n    k = 0\n    while k < 2:\n        k += 1\n"
         "        if n == 0:\n            v = 1\n        else:\n            v = n\n"
         "else:\n    v += n\nreturn v", {0: 1, 3: 3, 4: 6, INT_MAX: overflow}),
        ("v = 1\nif n < 2:\n    if n == 0:\n        v += 1\n"
         "    else:\n        v += 10 // n\nelse:\n    v += n\nreturn v",
         {-1: -9, 0: 2, 1: 11, 2: 3}),
        ("if n < 1:\n    if n >= 0:\n        x = 1 // n\n    else:\n        x = -n\n"
         "else:\n    x = n\nreturn x + 1", {-1: 2, 0: "division by zero", 2: 3, INT_MIN: overflow}),
        ("sum = n\nv = sum\nu = 1\nwhile u < n:\n    v *= 2\n    u += 1\nreturn v",
         {-1: -1, 0: 0, 3: 12}),
        ("v = count\ni = 0\nwhile i < len(s):\n    count = s[i] - 48\n"
         "    v += count\n    i += 1\nreturn v", {"": 0, "67": 13, "AB": 35}),
        ("by = 1\nu = 0\nwhile u < len(s):\n    by += s[u]\n    u += 1\nreturn by",
         {"": 1, "AB": 132}),
        ("by = 2\ni = 0\nwhile i < by:\n    if i > n:\n        return i\n"
         "    i += 1\nreturn -1", {-1: 0, 0: 1, 2: -1}),
        ("max = 1\nif n > max:\n    max = n\nreturn max", {0: 1, 2: 2}),
        ("max = 1\nif n < max:\n    max = n\nreturn max", {-1: -1, 3: 1}),
        ("hi = 4\nmax = 0\nif n >= 0 and n <= hi:\n    max = n\nreturn max",
         {-1: 0, 3: 3, 4: 4, 5: 0}),
        ("hi = 4\nmin = 0\nif n >= 0 and n < hi:\n    min = n\nreturn min",
         {-1: 0, 3: 3, 4: 0}),
        ("min = 0\nif n % 2 == 0:\n    min = n\nreturn min", {-2: -2, 1: 0, 4: 4}),
        ("i = 0\nmax = 0\nwhile i < 3:\n    if i > 1 and n % i == 0:\n"
         "        max = -(-9223372036854775808)\n    i += 1\nreturn max",
         {0: overflow, 1: 0, 2: overflow, INT_MAX: 0}),
        ("perform = n\nv = perform\nperform += 4\nreturn v + perform",
         {-1: 2, 3: 10, INT_MAX: overflow}),
        ("divides = n\nif n % divides == 0:\n    return 1\nreturn 0",
         {-1: 1, 0: "division by zero", 4: 1}),
        ("sum = n\nif sum % 2 == 0:\n    return 1\nreturn 0", {-1: 0, 0: 1, 2: 1}),
        ("perform = n\ncount = 0\nwhile perform > 0:\n    count += perform % 2\n"
         "    perform //= 2\nreturn count", {-1: 0, 0: 0, 5: 2, 7: 3}),
        ("comptime = n\ncomptime += 1\nx = n\nreturn comptime + x",
         {0: 1, 3: 7, INT_MAX: overflow}),
        ("t = n\nmin = 3\nwhile t % min == 0:\n    t //= min\nreturn t", {-18: -2, 5: 5, 27: 1}),
        ("d = len(s)\nt = 12\nwhile t % d == 0:\n    t //= d\nreturn t",
         {"": "division by zero", "AB": 3, "ABC": 4, "ABCDE": 12}),
        ("v = 18\ni = 0\nwhile i < len(s):\n    while v % s[i] == 0:\n"
         "        v //= s[i]\n    i += 1\nreturn v", {"": 18, "\x02": 9, "\x03": 2, "\x02\x03": 1}),
        ("v = 1\ni = 1\nwhile i <= 3:\n    v = v * n // -i\n    i += 1\nreturn v",
         {-3: 4, 0: 0, 6: -36, INT_MIN: overflow}),
        (f"v = 0\ni = {INT_MAX - 2}\nwhile i + 1 < {INT_MAX}:\n"
         "    v += 1\n    i += 2\nreturn v", {0: overflow}),
        (f"v = 0\ni = {INT_MAX - 1}\nwhile i <= n:\n    v = i + 1\n    i += 2\nreturn v",
         {INT_MAX - 2: 0, INT_MAX - 1: overflow, INT_MAX: overflow}),
        ("v = 0\ni = 0\nwhile i < n:\n    x = i\n    v += -x\n    i += 1\nreturn v",
         {0: 0, 3: -3}),
        ("v = 0\ni = 0\nwhile i < n:\n    x = i\n    v += (x + 1) * 2\n    i += 1\nreturn v",
         {0: 0, 3: 12}),
        ("return -9223372036854775808", {0: INT_MIN}),
        ("return n - -1", {0: 1, INT_MIN: INT_MIN + 1, INT_MAX: overflow}),
        ("return 0 - -n", {0: 0, INT_MIN: overflow, INT_MAX: INT_MAX}),
        ("if n == -9223372036854775808:\n    return 1\nreturn 0", {0: 0, INT_MIN: 1}),
        ("if n == 0 or 16 // n > 1:\n    return 1\nreturn 0",
         {INT_MIN: 0, -1: 0, 0: 1, 8: 1, 9: 0, INT_MAX: 0}),
        ("if n > 0 and n+1 > 4:\n    return 1\nreturn 0",
         {INT_MIN: 0, 0: 0, 3: 0, 4: 1, INT_MAX: overflow}),
        ("if len(s) == 0:\n    return 0\ni = 0\nwhile i < len(s):\n"
         "    if s[i] == 64 or s[i+1] < 65:\n        return 0\n    i += 1\nreturn 1",
         {"": 0, "@": 0, "B@": 0, "A": byte_bounds, "AAA": byte_bounds}),
        ("x = -9223372036854775808\nreturn x", {0: INT_MIN}),
        ("y = n\ny += 1\nreturn (y + 1) * 2", {4: 12, INT_MAX: overflow}),
        ("i = 0\nwhile i < n:\n    x = i + 1\n    i += 1\nreturn x", {-1: 0, 0: 0, 4: 4}),
        ("x = 3\nx = x % 2\nreturn x", {0: 1}),
        ("x = n\nx = (x * (n + 2) + x) % 17\nreturn x",
         {-5: 10, -1: -2, 0: 0, 3: 1, INT_MAX: overflow}),
        ("x = n\nx = (x * 2) // (n - 7)\nreturn x",
         {INT_MIN: overflow, -4: 0, 6: -12, 7: "division by zero", 9: 9, INT_MAX: overflow}),
        ("acc = 1\nk = 0\nwhile k < n:\n    acc = acc * (k+2) // (k+1)\n    k += 1\nreturn acc",
         {INT_MIN: 1, 0: 1, 1: 2, 4: 5, 28: 29}),
        ("acc = 1\nk = 0\nwhile k < 2:\n    acc = acc * n // (1-k)\n    k += 1\nreturn acc",
         {INT_MIN: overflow, -3: "division by zero", 0: "division by zero", INT_MAX: overflow}),
        ("acc = 0\nk = n\nwhile k <= n:\n    acc = (acc + k) % 5\n    k += 1\nreturn acc",
         {INT_MIN: -3, -12: -2, 0: 0, 7: 2, INT_MAX: overflow}),
        ("k = 1\nacc = 0\nwhile k <= n:\n    acc = (acc + 3) % k\n    k += 2\nreturn acc",
         {-1: 0, 1: 0, 2: 0, 4: 0, 5: 3, 7: 6}),
        (table + "x = n\nx = (x * 2 + table[n]) % 101\nreturn x",
         {INT_MIN: overflow, -1: bounds, 200: 97, 257: bounds, INT_MAX: overflow}),
        (table + "table[3] = n\ntable[3] = (table[3] * 2 + table[3]) % 17\nreturn table[3]",
         {INT_MIN: overflow, -12: -2, 0: 0, 5: 15, 6: 1, INT_MAX: overflow}),
        (table + "table[n] = (table[n] + 1) % n\nreturn table[n]",
         {-1: bounds, 0: "division by zero", 1: 0, 44: 1, 256: 1, 257: bounds}),
        # Packed scans keep the signed remainder and check the multiply
        # before a potentially trapping contribution.
        ("h = 0\ni = 0\nwhile i < len(s):\n    h = (h*17+(s[i]-65))%13\n"
         "    i += 1\nreturn h", {"": 0, "BA": 4, "AZ": 12, "@A": -4}),
        ("h = 0\ni = 0\nwhile i < len(s):\n    h = (h*9223372036854775807+9//(s[i]-66))%13\n"
         "    i += 1\nreturn h", {"": 0, "A": -9, "B": "division by zero", "AB": overflow}),
        # Stable first ties, including the untested zero fallback when
        # there are no scores, and the first out-of-range table score.
        (table + "table[1] = 3\ntable[2] = 3\nbest = 0\ni = 1\nwhile i < n:\n"
         "    if table[i] > table[best]:\n        best = i\n    i += 1\nreturn best",
         {-1: 0, 0: 0, 1: 0, 2: 1, 3: 1, 257: 1, 258: bounds}),
        ("best = 0\ni = 1\nwhile i < len(s):\n    if s[best] > s[i]:\n"
         "        best = i\n    i += 1\nreturn best",
         {"": 0, "a": 0, "bbbb": 0, "zaab": 1, "baZ": 2}),
        # Even the last term of an exclusive scan must be checked.
        ("v = 0\np = 0\ni = 0\nwhile i < 2:\n    v += p\n    p += n\n    i += 1\nreturn v",
         {INT_MIN: overflow, -8: -8, 0: 0, 12: 12, INT_MAX: overflow}),
        ("v = 0\np = 0\ni = 0\nwhile i < n:\n    v += p\n    p += 7 // (i-1)\n"
         "    i += 1\nreturn v", {-3: 0, 0: 0, 1: 0, 2: "division by zero"}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    j = i+1\n    while j < len(s):\n"
         "        v += s[i] - s[j]\n        j += 1\n    i += 1\nreturn v",
         {"": 0, "x": 0, "abc": -4, "cba": 4, "bba": 2}),
        ("t = n\nv = 0\nwhile t > 0:\n    v += t % 2\n    t //= 2\nreturn v",
         {INT_MIN: 0, -1: 0, 0: 0, 5: 2, INT_MAX: 63}),
        ("t = n\nv = 3\nwhile t > 0:\n    v += t % 10\n    t //= 10\nreturn v",
         {-10: 3, 0: 3, 507: 15, INT_MAX: 91}),
        ("t = n\nv = 0\ni = 0\nwhile i < 3:\n    v = 10*v+t%10\n    t //= 10\n    i += 1\nreturn v",
         {INT_MIN: -808, -1357: -753, 0: 0, 20: 20, 8: 800, INT_MAX: 708}),
        ("x = n\nv = 0\nwhile x > 0:\n    if x % 2 == 1:\n        return v\n"
         "    v += 1\n    x //= 2\nreturn v", {-1: 0, 0: 0, 16: 4, 11: 0}),
        ("x = n\nv = 0\nwhile x > 0:\n    v = v * 10 + x % 10\n    x //= 10\nreturn v",
         {-3: 0, 18: 81, 120: 21, 1000000000000000039: overflow}),
        ("x = n\nv = 0\nwhile x > 0:\n    x //= 3\n    v += x\nreturn v",
         {INT_MIN: 0, -1: 0, 0: 0, 2: 0, 3: 1, 28: 13, 81: 40}),
        ("x = n\nv = 1\nwhile x > 6:\n    x //= 7\n    v += 1\nreturn v",
         {INT_MIN: 1, 0: 1, 6: 1, 7: 2, 48: 2, 49: 3, 343: 4}),
        ("x = n\nif x == 0:\n    return 0\nwhile x % 2 == 0:\n    x //= 2\nreturn x",
         {INT_MIN: -1, -72: -9, 0: 0, 1: 1, 9: 9, 64: 1, INT_MAX: INT_MAX}),
        ("x = 72\nwhile x % n == 0:\n    x //= n\nreturn x",
         {INT_MIN: 72, -2: -9, 0: "division by zero", 3: 8, 6: 2, 9: 8, INT_MAX: 72}),
        ("x = -9223372036854775808\nif x % n == 0:\n    return 1\nreturn 0",
         {INT_MIN: 1, -1: overflow, 0: "division by zero", 1: 1, 3: 0, INT_MAX: 0}),
        ("x = n\nv = 0\nwhile x % 3 == 0:\n    v += 1\n    x //= 3\nreturn v",
         {INT_MIN: 0, -81: 4, -15: 1, 1: 0, 24: 1, 243: 5}),
        ("x = n\nv = 9223372036854775807\nwhile x % 5 == 0:\n    v += 1\n    x //= 5\nreturn v",
         {-5: overflow, 0: overflow, 1: INT_MAX, 10: overflow}),
        ("x = n\nv = 0\ni = 0\nwhile i < 5:\n    v = v*2+x%2\n    x //= 2\n    i += 1\nreturn v",
         {INT_MIN: 0, -7: -28, 0: 0, 3: 24, 35: 24, INT_MAX: 31}),
        ("x = 0\nif n > 0:\n    x += 1\nelse:\n    x -= 1\nreturn x", {1: 1, 0: -1}),
        ("if n > 0:\n    return 1\n    x = 2\nreturn 0", {2: 1, 0: 0}),
        ("return 1\nreturn 0", {0: 1}),
        (table + "table[1] = 42\nreturn table[0 - 1 + 2]", {0: 42}),
        (table + "table[1] = 7\nreturn table[1 + n]", {0: 7, -2: bounds, INT_MAX: overflow}),
        (table + "table[0] = 2\ntable[3] = 9\nreturn table[1 + table[0]]", {0: 9}),
        (table + "table[1] = 2\ntable[2] = 7\nv = 0\ni = 0\nwhile i < 2:\n"
         "    v += n\n    i += 1\nreturn table[table[1 + v]]",
         {-1: bounds, 0: 7, 1: 0, INT_MAX: overflow}),
        (table + "v = 0\ni = 0\nwhile i < 2:\n    v += n\n    i += 1\nreturn table[v + 1 // n]",
         {-1: bounds, 0: "division by zero", 1: 0, INT_MIN: overflow}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    v += s[i] - 48\n    i += 1\nreturn s[v]",
         {"": byte_bounds, "0": 48, "01": 49, "10": 48, "22": byte_bounds, "/": byte_bounds}),
        (table + "table[1] = 7\nv = 0\nx = 1 // n\nv += table[x]\nreturn v",
         {-1: bounds, 0: "division by zero", 1: 7, 2: 0}),
        (table + "return table[-1]", {0: bounds}),
        (table + "return table[0 - 1]", {0: bounds}),
        (table + "return table[-9223372036854775808]", {0: bounds}),
        (table + "table[n] = table[n] + 1\nreturn table[n]", {256: 1, 257: bounds}),
        ("i = n\nwhile i <= n:\n    i += 1\nreturn 0", {0: 0, INT_MAX: overflow}),
        ("cursor = n\nwhile cursor <= n:\n    cursor += 1\nreturn cursor",
         {INT_MIN: INT_MIN+1, -5: -4, INT_MAX-1: INT_MAX, INT_MAX: overflow}),
        ("index = 0\nr = n\nwhile index < r:\n    r -= index\n    index += 1\nreturn index",
         {-3: 0, 0: 0, 1: 1, 5: 3, 10: 4}),
        ("k = n - 1\nwhile k > 0:\n    if 12 // k == 2:\n        return k\n"
         "    k -= 1\nreturn 0", {INT_MIN: overflow, -3: 0, 0: 0, 4: 0, 6: 5, 7: 6, 9: 6}),
        ("if n < 3:\n    return 0\np = 3\nwhile p * p <= n:\n    if n % p == 0:\n"
         "        return 0\n    p += 1\nreturn 1", {-3: 0, 2: 0, 3: 1, 9: 0, 29: 1, 35: 0}),
        ("p = n\nwhile p <= n:\n    if p == 1:\n        return 1\n    p += 1\nreturn 0",
         {INT_MIN: 0, 0: 0, 1: 1, 2: 0, INT_MAX: overflow}),
        ("i = 0\nwhile i < len(s):\n    if s[i] == 65:\n        return 9 // i\n"
         "    i += 1\nreturn -1", {"": -1, "A": "division by zero", "BA": 9, "BC": -1, "BBA": 4}),
        ("i = 0\nwhile s[i] == 65:\n    i += 1\nreturn i",
         {"": byte_bounds, "B": 0, "AA": byte_bounds, "AAB": 2}),
        ("if len(s) < 3:\n    return 0\nreturn s[2] + s[1] - s[0]",
         {"": 0, "AB": 0, "ABC": 68, "DCBA": 65}),
        ("return s[0] + s[1] - s[2]", {"": byte_bounds, "AB": byte_bounds, "ABC": 64}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    j = len(s) - i - 1\n"
         "    v += s[j] - s[j+1]\n    i += 1\nreturn v",
         {"": 0, "A": byte_bounds, "ABCD": byte_bounds}),
        ("lower = 0\nupper = n + 1\nwhile lower + 1 < upper:\n"
         "    probe = (lower + upper) // 2\n    if probe * probe <= n:\n"
         "        lower = probe\n    else:\n        upper = probe\nreturn lower",
         {INT_MIN: 0, -1: 0, 0: 0, 1: 1, 48: 6, 49: 7, INT_MAX-1: overflow, INT_MAX: overflow}),
        ("left = 1\nright = n\nwhile left < right:\n"
         "    pivot = (left + right) // 2\n    if pivot < 4:\n"
         "        left = pivot + 1\n    else:\n        right = pivot\nreturn left",
         {-5: 1, 1: 1, 2: 2, 4: 4, 12: 4, INT_MAX: overflow}),
        ("start = 0\nend = len(s)\nwhile start < end:\n"
         "    point = (start + end) // 2\n    if s[point] < 55 and 3 // (point - 2) > 0:\n"
         "        start = point + 1\n    else:\n        end = point\nreturn start",
         {"": 0, "abc": 0, "abcde": 0, "12345": "division by zero", "123456": 6}),
        ("x = n\nv = 1\nwhile x > 0:\n    x //= 3\n    v += 1\nreturn v",
         {-1: 1, 0: 1, 1: 2, 8: 3, 9: 4}),
        ("x = n\nv = 9223372036854775807\nwhile x > 0:\n    x //= 2\n    v += 1\nreturn v",
         {-1: INT_MAX, 1: overflow}),
        ("x = n\nv = 9223372036854775807\nwhile x > 0:\n    v += 1\n    x //= n-1\nreturn v",
         {0: INT_MAX, 1: overflow}),
        ("i = n\nwhile i <= n:\n    return i\n    i += 1\nreturn 0", {0: 0, INT_MAX: INT_MAX}),
        ("i = n\nv = 0\nwhile i <= n:\n    v += 1\n    i += 2\nreturn v",
         {INT_MIN: 1, INT_MAX-2: 1, INT_MAX-1: overflow, INT_MAX: overflow}),
        ("m = n\ni = 2\nv = 0\nwhile i <= m:\n    m -= 2\n    v += i\n    i += 1\nreturn v",
         {-2: 0, 2: 2, 5: 5, 12: 14}),
        ("i = n\nv = 0\nwhile i <= n:\n    if i > 0:\n        v += 1\n"
         "        i += 3\n    else:\n        i += 1\nreturn v",
         {0: 0, 1: 1, INT_MAX-3: 1, INT_MAX-2: overflow, INT_MAX-1: overflow}),
        ("i = 0\nv = 0\nwhile i < len(s):\n    if s[i] == 37:\n        i += 2\n"
         "    v += s[i]\n    i += 1\nreturn v",
         {"": 0, "%": byte_bounds, "%1": byte_bounds, "%1A": 65, "B%1C": 133}),
        ("i = 0\nv = 0\nwhile i < len(s):\n    if s[i] == 37:\n        i = len(s) - 1\n"
         "    v += s[i]\n    i += 1\nreturn v", {"": 0, "%": 37, "A%xy": 186}),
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
        # Only the leading position test can guard the first comparison.
        ("run = 0\nbest = 0\ni = 0\nwhile i < len(s):\n"
         "    if i > 0 and s[i-1] < s[i] and 10 // (i - 3) < 0:\n"
         "        run += 1\n    else:\n        run = 1\n"
         "    if run > best:\n        best = run\n    i += 1\nreturn best",
         {"": 0, "a": 1, "abc": 3, "abbA": 2, "abcd": "division by zero"}),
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
        ("v = 0\na = 0\nreturn v", {0: 0}),
        ("v = 0\na = 0\na += n\nreturn a + v", {1: 1}),
        ("v = 0\nif n > 0:\n    a = 1\na = 0\nreturn a + v", {1: 0}),
        ("a = n\nv = a\nreturn v", {-1: -1, 4: 4}),
        ("v = 0\ni = 1\nwhile i < len(s) - 1:\n"
         "    v += s[i - 1] + s[i] + s[i + 1]\n    i += 2\nreturn v",
         {"": 0, "abc": 294, "abcde": 594}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    v += s[s[i]]\n    i += 1\nreturn v",
         {"": 0, "0": byte_bounds, "\x01\x01": 2}),
        ("v = 0\ni = 0\nwhile i < len(s):\n"
         "    if i == 0 or s[i - 1] != s[i]:\n        v += 1\n    i += 1\nreturn v",
         {"": 0, "aaba": 3}),
        ("v = 0\ni = 0\nwhile i < len(s):\n"
         "    if s[i] == 97 or s[i] == 98 or s[i] == 99:\n        v += 1\n"
         "    i += 1\nreturn v", {"": 0, "dbcaab": 5, "é": 0}),
        ("prev = 7\ni = 0\nwhile i < len(s):\n    prev += s[i]\n"
         "    i += 1\nreturn prev", {"": 7, "ab": 202}),
        ("i = 0\nwhile i < len(s):\n    if s[i] == 65:\n        return i\n"
         "    i += 1\nreturn len(s)", {"": 0, "ABC": 0, "xyAz": 2, "xyz": 3}),
        ("i = 0\nwhile i < len(s):\n    if s[i] == 65:\n        return s[i]\n"
         "    i += 1\nreturn -1", {"": -1, "ABC": 65, "xyz": -1}),
        ("i = 0\nwhile i < len(s):\n    if s[i] == 65:\n        return i\n"
         "    i += 1\nreturn s[10]", {"": byte_bounds, "aA": 1, "xx": byte_bounds}),
        ("i = 1\nwhile i < n:\n    if 10 // (2 - i) == 10:\n        return i\n"
         "    i += 1\nreturn -1", {-1: -1, 1: -1, 17: 1}),
        ("length = 0\nlongest = 0\ni = 0\nwhile i < len(s):\n"
         "    if i > 0 and s[i] == s[i-1]:\n        length += 1\n    else:\n"
         "        length = 1\n    if length > longest:\n        longest = length\n"
         "    i += 1\nreturn longest", {"": 0, "x": 1, "xyyz": 2, "aaaabb": 4}),
        ("v = 1\ni = 2\nwhile i < n:\n    v *= i\n    i += 1\nreturn v",
         {-3: 1, 5: 24, 21: 2432902008176640000, 22: overflow}),
        ("v = 9\ni = 0\nwhile i < n:\n    if 5 - i < v:\n        v = 5 - i\n"
         "    i += 1\nreturn v", {-2: 9, 3: 3, 11: -5}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    v += (s[i] - 48) * (s[i] - 48)\n"
         "    i += 1\nreturn v", {"": 0, "0": 0, "/42": 21}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    v += i * (s[i] - 48)\n"
         "    i += 1\nreturn v", {"": 0, "0": 0, "134": 11}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    if i == 0 or s[i-1] != s[i]:\n"
         "        v += s[i] - 48\n    i += 1\nreturn v", {"": 0, "112": 3, "1/1": 1}),
        ("i = 0\nwhile i < len(s):\n    if i == 0 or s[i-3] == s[i]:\n"
         "        return i\n    i += 1\nreturn -1", {"": -1, "A": 0, "xx": 0}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    if i == 0 or s[i-2] != s[i+2]:\n"
         "        v += 1\n    i += 1\nreturn v", {"": 0, "A": 1, "12": byte_bounds}),
        ("i = 2\nwhile i < len(s):\n    if s[i-2] == 65 and s[i] == 67:\n"
         "        return i - 2\n    i += 1\nreturn -1",
         {"": -1, "AB": -1, "ABCABC": 0, "xAzC": 1, "AAB": -1}),
        ("i = 1\nwhile i < len(s):\n    if s[i-1] == 65 or s[i+1] == 67:\n"
         "        return i - 1\n    i += 1\nreturn 17",
         {"": 17, "A": 17, "AB": 0, "xxC": 0, "xy": byte_bounds}),
        ("i = 1\nwhile i < len(s):\n    if 10 // (i - 2) == 0:\n"
         "        return i - 1\n    i += 1\nreturn -1",
         {"AB": -1, "ABC": "division by zero"}),
        ("if len(s) == 0:\n    return 0\ni = 0\nwhile i < len(s):\n"
         "    c = s[i]\n    if c < 65 or c > 90 or (i == 0 and c == 66):\n"
         "        return 0\n    i += 1\nreturn 1",
         {"": 0, "ABC": 1, "BCD": 0, "ab": 0, "CB": 1}),
        ("k = 65\nwhile k < 68:\n    j = 0\n"
         "    while j < len(s) and s[j] != k:\n        j += 1\n"
         "    if j == len(s):\n        return 0\n    k += 1\nreturn 1",
         {"": 0, "BCA": 1, "AB": 0, "CBaxA": 1}),
        (table + "i = 0\nv = 0\nwhile i < len(s):\n    k = s[i] - 48\n"
         "    table[k] += 1\n    if table[k] > v:\n        v = table[k]\n"
         "    i += 1\nreturn v", {"": 0, "3133": 3, "0": 1, "/": bounds}),
        (table + "i = 0\nv = 0\nwhile i < len(s):\n    v += table[s[i] - 48]\n"
         "    table[s[i] - 48] += 2\n    i += 1\nreturn v",
         {"": 0, "111": 6, "3131": 4, "/": bounds}),
        (table + "i = 0\nv = 0\nwhile i < len(s):\n    if s[i] >= 48:\n"
         "        table[s[i] - 48] += 1\n        v += table[s[i] - 48]\n    i += 1\nreturn v",
         {"": 0, "/": 0, "131/1": 7, "111": 6}),
        (table + "i = 0\nwhile i < len(s):\n    if table[s[i] - 48] > 0:\n"
         "        return i\n    table[s[i] - 48] = 1\n    i += 1\nreturn -1",
         {"": -1, "131/": 2, "10/": bounds, "123": -1}),
        ("a = 2\nb = 3\ni = 0\nwhile i < n:\n    t = (a + b) % 17\n"
         "    a = b\n    b = t\n    i += 1\nreturn a * 100 + b",
         {0: 203, 1: 305, 2: 508, 3: 813, 4: 1304, 5: 400}),
        ("a = n\nb = 1\ni = 0\nwhile i < 2:\n    t = a + b\n"
         "    a = b\n    b = t\n    i += 1\nreturn a",
         {0: 1, -2: -1, 2**63-1: overflow, 2**63-2: overflow}),
        ("v = 0\ni = 0\nwhile i < 1:\n    d = n - 1\n    v += d * d\n    i += 1\nreturn v",
         {0: 1, 1: 0, 3037000500: 3037000499**2, 3037000501: overflow, INT_MIN: overflow}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i] - 65\n    y = s[i+1] - 65\n"
         "    v += x * x + y * y\n    i += 2\nreturn v",
         {"": 0, "BA": 1, "BBCA": 6, "A": byte_bounds, "ABC": byte_bounds}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i] + 3037000500\n    y = s[i+1] + 1\n"
         "    v += x * x + y * y\n    i += 2\nreturn v",
         {"": 0, "A": byte_bounds, "AB": overflow}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    v += s[i] * s[i+1]\n    i += 2\nreturn v",
         {"": 0, "A": byte_bounds, "AB": 4290, "AB12": 6740, "AB1": byte_bounds}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    v += s[i]\n    i += 2\nreturn v",
         {"": 0, "A": 65, "AB": 65, "AB1": 114}),
        ("i = 0\nwhile i < len(s):\n    if s[i] == 65 or s[i+1] == 66:\n        return i\n"
         "    i += 2\nreturn -1", {"": -1, "A": 0, "C": byte_bounds, "CBA": 0, "CCA": 2}),
        ("v = 0\ni = 1\nwhile i < len(s)-1:\n    v += s[i-1] + s[i+1]\n    i += 1\nreturn v",
         {"": 0, "A": 0, "AB": 0, "ABC": 132, "ABCD": 266}),
        ("v = 0\ni = 1\nwhile i < len(s)-1:\n    if s[i] > s[i-1]:\n        v += 1\n"
         "    i += 1\nreturn v", {"": 0, "A": 0, "AB": 0, "ABC": 1, "ABCD": 2}),
        ("i = 1\nwhile i < len(s)-1:\n    if s[i] > s[i+1]:\n        return i\n"
         "    i += 1\nreturn -1", {"": -1, "A": -1, "AB": -1, "ACA": 1, "ABCA": 2}),
        # Nested windows: the inner endpoint reads the outer position;
        # a conditional must still shield the previous byte and both
        # table references must use the same checked inner index.
        ("v = 0\ni = 0\nwhile i < len(s):\n    j = 0\n    while j < i:\n"
         "        v += s[i] + s[j]\n        j += 1\n    i += 1\nreturn v",
         {"": 0, "A": 0, "AA": 130, "ABC": 396, "ABCD": 798}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    j = i + 1\n    while j < len(s):\n"
         "        if s[i] < s[j]:\n            v += 1\n        j += 1\n    i += 1\nreturn v",
         {"": 0, "ABC": 3, "ABBA": 2, "CBA": 0}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    j = 0\n    while j < i:\n"
         "        if j == 0 or s[j-1] <= s[i]:\n            v += 1\n"
         "        j += 1\n    i += 1\nreturn v", {"": 0, "ABC": 3, "CBA": 2, "CC": 1}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    j = 0\n    while j < i:\n"
         "        v += s[i] - s[j-1]\n        j += 1\n    i += 1\nreturn v",
         {"": 0, "0": 0, "AB": byte_bounds}),
        (table + "v = 0\ni = 0\nwhile i < len(s):\n    j = 0\n    while j < i:\n"
         "        table[j] += s[i]\n        v += table[j] + s[j]\n"
         "        j += 1\n    i += 1\nreturn v", {"": 0, "AB": 131, "ABC": 462, "AAA": 455}),
        ("y = 5\nv = 0\ni = 0\nwhile i < len(s):\n    j = 0\n    while j < i:\n"
         "        v += s[i] + s[j] + y\n        j += 1\n    i += 1\nreturn v",
         {"": 0, "AB": 136, "ABC": 411}),
        ("v = 0\ni = 0\nwhile i < 3:\n    v += s[i]\n    i += 1\nreturn v",
         {"": byte_bounds, "AB": byte_bounds, "ABCD": 198}),
        # Wave-1 / Wave-2 generic synthetic probes (values + exact traps).
        # Primes: trial-division factor loop and distinct prime count.
        ("x = n\nv = n\np = 2\nwhile p * p <= x:\n    if x % p == 0:\n        v -= v // p\n"
         "        while x % p == 0:\n            x //= p\n    p += 1\nif x > 1:\n    v -= v // x\nreturn v",
         {-5: -5, 0: 0, 1: 1, 2: 1, 12: 4, 97: 96, 1000: 400}),
        ("x = n\nv = 0\np = 2\nwhile p * p <= x:\n    if x % p == 0:\n        v += 1\n"
         "        while x % p == 0:\n            x //= p\n    p += 1\nif x > 1:\n    v += 1\nreturn v",
         {-5: 0, 0: 0, 1: 0, 2: 1, 12: 2, 30: 3, 97: 1}),
        # Power (binary exponentiation mod M) and continued-fraction ratio.
        ("x = n\nb = 13\nv = 1\nwhile x > 0:\n    if x % 2 == 1:\n        v = v * b % 1009\n"
         "    b = b * b % 1009\n    x //= 2\nreturn v",
         {-1: 1, 0: 1, 1: 13, 3: 179, 100: 309, INT_MAX: 184}),
        ("a = n\nb = 17\nv = 0\nwhile b > 0:\n    v += a // b\n    r = a % b\n"
         "    a = b\n    b = r\nreturn v",
         {-5: 0, 0: 0, 1: 17, 17: 1, 100: 15, INT_MAX: 542551296285575057}),
        # Memo (numeric suffix += mod M, numeric min-lags, text repeat-for, expr memo).
        (table + "table[0] = 1\ni = 1\nwhile i <= n:\n    table[i] = 0\n    i += 1\n"
         "i = 1\nwhile i <= n:\n    j = i\n    while j <= n:\n"
         "        table[j] = (table[j] + table[j - i]) % 10007\n        j += 1\n"
         "    i += 1\nreturn table[n]",
         {-1: bounds, 0: 1, 5: 7, 10: 42, 257: bounds, INT_MAX: bounds}),
        (table + "table[0] = 0\ni = 1\nwhile i <= n:\n    v = table[i - 1] + 1\n"
         "    if i >= 3 and table[i - 3] + 1 < v:\n        v = table[i - 3] + 1\n"
         "    if i >= 5 and table[i - 5] + 1 < v:\n        v = table[i - 5] + 1\n"
         "    table[i] = v\n    i += 1\nreturn table[n]",
         {-1: bounds, 0: 0, 1: 1, 6: 2, 7: 3, 257: bounds}),
        (table + "table[0] = 1\nk = 0\nwhile k < 4:\n    i = 0\n    while i < len(s):\n"
         "        if table[s[i] - 48] == 1:\n            table[s[i + 1] - 48] = 1\n"
         "        i += 2\n    k += 1\nreturn table[4]",
         {"": 0, "0114": 1, "02": 0, "0": byte_bounds, "\n": bounds}),
        (table + "v = 0\ni = 0\nwhile i < len(s):\n    cur = 1\n    j = 0\n"
         "    while j < i:\n        if s[j] < s[i] and table[j] >= cur:\n"
         "            cur = table[j] + 1\n        j += 1\n    table[i] = cur\n"
         "    if cur > v:\n        v = cur\n    i += 1\nreturn v",
         {"": 0, "a": 1, "321": 1, "1324": 3}),
        # Grid 2D rolling-row DP (edit distance + bounds trap on > 256 right half).
        (table + "half = len(s) // 2\nwidth = len(s) - half\nj = 0\nwhile j <= width:\n"
         "    table[j] = j\n    j += 1\ni = 1\nwhile i <= half:\n    diag = table[0]\n"
         "    table[0] = i\n    j = 1\n    while j <= width:\n        old = table[j]\n"
         "        v = diag\n        if s[i - 1] != s[half + j - 1]:\n            v += 1\n"
         "        if old + 1 < v:\n            v = old + 1\n"
         "        if table[j - 1] + 1 < v:\n            v = table[j - 1] + 1\n"
         "        table[j] = v\n        diag = old\n        j += 1\n    i += 1\nreturn table[width]",
         {"": 0, "ab": 1, "abab": 0, "abcd": 2, "a" * 514: bounds}),
        # Folds: 1-state bare seed, 2-state mod shift, 2-state max, 2-state when.
        ("v = 1000\ni = 0\nwhile i < len(s):\n    v += v * (s[i] - 48) // 100\n"
         "    i += 1\nreturn v", {"": 1000, "0": 1000, "50": 1050, "\n": 620}),
        ("a = 0\nb = 1\ni = 0\nwhile i < n:\n    t = (a + b) % 10007\n"
         "    a = b\n    b = t\n    i += 1\nreturn a", {-1: 0, 0: 0, 1: 1, 10: 55, 100: 6545}),
        ("a = 0\nb = 0\ni = 0\nwhile i < len(s):\n    t = a + s[i] - 48\n"
         "    a = b\n    if t > b:\n        b = t\n    i += 1\nreturn b",
         {"": 0, "9": 9, "1234": 6, "909": 18}),
        ("a = 0\nb = 1\ni = 0\nwhile i < len(s):\n    v = 0\n    if s[i] != 48:\n        v = b\n"
         "    if i > 0 and (s[i - 1] == 49 or (s[i - 1] == 50 and s[i] <= 54)):\n        v += a\n"
         "    a = b\n    b = v % 10007\n    i += 1\nreturn b",
         {"": 1, "0": 0, "12": 2, "226": 3, "2\x01": 2}),
        # Double modular sum (`sums [seed] into a`) & finite differences (`diff`, `diff diff`, `pack.zigzag`).
        ("a = 1\nb = 0\ni = 0\nwhile i < len(s):\n    a = (a + s[i]) % 65521\n"
         "    b = (b + a) % 65521\n    i += 1\nreturn 65536 * b + a",
         {"": 1, "0": 3211313, "abc": 38600999}),
        ("v = 0\ni = 1\nwhile i < len(s):\n    d = s[i] - s[i - 1]\n"
         "    if d < 0:\n        v -= d\n    else:\n        v += d\n    i += 1\nreturn v",
         {"": 0, "a": 0, "1324": 5, "\x01\x7f": 126}),
        ("v = 0\ni = 2\nwhile i < len(s):\n    d = s[i] - s[i - 2]\n"
         "    if d < 0:\n        v -= d\n    else:\n        v += d\n    i += 1\nreturn v",
         {"": 0, "12": 0, "1324": 2, "\x01a\x7f": 126}),
        ("v = 0\ni = 1\nwhile i < len(s):\n    if s[i] > s[i - 1]:\n        v += s[i] - s[i - 1]\n"
         "    i += 1\nreturn v", {"": 0, "a": 0, "1324": 4, "951": 0}),
        ("v = 0\ni = 1\nwhile i < len(s) - 1:\n    d = s[i - 1] + s[i + 1] - 2 * s[i]\n"
         "    v += d * d\n    i += 1\nreturn v", {"": 0, "12": 0, "1324": 18}),
        ("last = 0\nv = 0\ni = 0\nwhile i < len(s):\n    x = s[i] - 48\n    d = x - last\n"
         "    if d < 0:\n        v = v * 19 - 2 * d - 1\n    else:\n        v = v * 19 + 2 * d\n"
         "    v = v % 10007\n    last = x\n    i += 1\nreturn v",
         {"": 0, "0": 0, "190": 1043, "\x01\x7f": 2019}),
        # Peaks (seed=0 even on negative byte) & mins with explicit seed.
        ("edge = 0\nreach = 0\nv = 0\ni = 0\nwhile i + 1 < len(s):\n    nxt = i + s[i] - 48\n"
         "    if nxt > reach:\n        reach = nxt\n    if i == edge:\n"
         "        if reach == edge:\n            return -1\n        v += 1\n        edge = reach\n"
         "    i += 1\nreturn v", {"": 0, "0": 0, "10": 1, "/0": -1, "210": 1}),
        ("low = 58\nv = 0\ni = 0\nwhile i < len(s):\n    if s[i] < low:\n        low = s[i]\n"
         "    if s[i] - low > v:\n        v = s[i] - low\n    i += 1\nreturn v",
         {"": 0, "0": 0, "919": 8, "/9": 10}),
        # Balance exact, runs, skip, toggle, split(N) D.
        ("depth = 0\nbest = 0\ni = 0\nwhile i < len(s):\n    if s[i] == 40:\n        depth += 1\n"
         "    else:\n        depth -= 1\n    if depth < 0:\n        return -1\n"
         "    if depth > best:\n        best = depth\n    i += 1\nif depth != 0:\n    return -1\nreturn best",
         {"": 0, "()": 1, "(())": 2, ")(": -1, "(()": -1}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    if s[i] != 32 and (i == 0 or s[i - 1] == 32):\n"
         "        v += 1\n    i += 1\nreturn v", {"": 0, "   ": 0, " a  b ": 2, "x": 1}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    if s[i] >= 53:\n        v += 1\n"
         "        i += 3\n    else:\n        i += 1\nreturn v", {"": 0, "5555": 2, "4445": 1}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    if s[i] == 37:\n        i += 2\n"
         "    v += 1\n    i += 1\nreturn v", {"": 0, "%": 1, "%12%3": 2, "abc": 3}),
        ("q = 0\nv = 1\ni = 0\nwhile i < len(s):\n    if s[i] == 34:\n        q = 1 - q\n"
         "    if s[i] == 44 and q == 0:\n        v += 1\n    i += 1\nreturn v",
         {"": 1, 'a,"b,c",d': 3, '"a,b': 1}),
        ("parts = 0\nv = 0\nwidth = 0\ni = 0\nwhile i < len(s):\n    if s[i] == 46:\n"
         "        if width == 0:\n            return 0\n        parts += 1\n        width = 0\n        v = 0\n"
         "    else:\n        if width > 0 and v == 0:\n            return 0\n        width += 1\n"
         "        v = v * 10 + s[i] - 48\n        if v > 255:\n            return 0\n    i += 1\n"
         "if width > 0 and parts == 3:\n    return 1\nreturn 0",
         {"": 0, "1.2.3.4": 1, "01.2.3.4": 0, "256.0.0.1": 0, "1.2.3": 0, "1.2.3.4.5": 0, "\n.0.0.0": 1}),
        # Fill + replace (trap ordering on "\n" vs "0"), insert, ends, fit.
        (table + "i = 0\nwhile i < 10:\n    table[i] = i\n    i += 1\nv = 10\ni = 0\n"
         "while i < len(s):\n    a = table[s[i] - 48]\n    b = table[s[i + 1] - 48]\n"
         "    if a != b:\n        v -= 1\n        j = 0\n        while j < 10:\n"
         "            if table[j] == b:\n                table[j] = a\n            j += 1\n"
         "    i += 2\nreturn v",
         {"": 10, "0112": 8, "00": 10, "0": byte_bounds, "\n": bounds}),
        (table + "i = 0\nwhile i < len(s):\n    j = i\n"
         "    while j > 0 and table[j - 1] > s[i]:\n        table[j] = table[j - 1]\n        j -= 1\n"
         "    table[j] = s[i]\n    i += 1\nv = 0\ni = 0\nwhile i < len(s):\n"
         "    v += i * table[i]\n    i += 1\nreturn v", {"": 0, "312": 152, "cba": 296}),
        ("left = 0\nright = len(s) - 1\nlo = 0\nhi = 0\nv = 0\nwhile left <= right:\n"
         "    x = s[left]\n    y = s[right]\n    if x < y:\n        if x > lo:\n            lo = x\n"
         "        v += lo - x\n        left += 1\n    else:\n        if y > hi:\n            hi = y\n"
         "        v += hi - y\n        right -= 1\nreturn v", {"": 0, "1": 0, "919": 8, "1321": 0}),
        ("v = 0\ni = 1\nwhile i < len(s) - 1:\n    if s[i] > s[i - 1] and s[i] > s[i + 1]:\n"
         "        v += 1\n    i += 1\nreturn v", {"": 0, "12": 0, "132": 1, "1324": 1}),
        # Every + char-class ranges + in s + SliceEq + rev + argmin lex + find "...".
        ("if len(s) == 0:\n    return 0\ni = 0\nwhile i < len(s):\n    c = s[i]\n"
         "    if c != 95 and (c < 97 or c > 122) and (i == 0 or c < 48 or c > 57):\n"
         "        return 0\n    i += 1\nreturn 1",
         {"": 0, "_a1": 1, "1a": 0, "a-b": 0, "z9_": 1}),
        ("i = 1\nwhile i < len(s):\n    j = i\n"
         "    while j < len(s) and s[j] == s[j - i]:\n        j += 1\n"
         "    if j == len(s):\n        return i\n    i += 1\nreturn len(s)",
         {"": 0, "a": 1, "abab": 2, "abcab": 3, "abcd": 4}),
        ("half = len(s) // 2\nv = 0\ni = 0\nwhile i < half:\n    j = half\n"
         "    while j < len(s):\n        k = 0\n"
         "        while i + k < half and j + k < len(s) and s[i + k] == s[j + k]:\n"
         "            k += 1\n        if k > v:\n            v = k\n        j += 1\n"
         "    i += 1\nreturn v", {"": 0, "a": 0, "abcd": 0, "abcabc": 3, "abac": 1}),
        (table + "i = 0\nwhile i < len(s):\n    table[s[i] - 48] += 1\n    i += 1\n"
         "i = 0\nr = len(s) // 2\nwhile r >= table[i]:\n    r -= table[i]\n    i += 1\nreturn i",
         {"": bounds, "0": 0, "9": 9, "0123456789": 5, "/": bounds}),
        ("best = 0\ni = 1\nwhile i < len(s):\n    j = 0\n"
         "    while j < len(s) and s[(i + j) % len(s)] == s[(best + j) % len(s)]:\n        j += 1\n"
         "    if j < len(s) and s[(i + j) % len(s)] < s[(best + j) % len(s)]:\n        best = i\n"
         "    i += 1\nreturn best", {"": 0, "a": 0, "bca": 2, "aba": 2, "abab": 0}),
        ("i = 0\nwhile i < len(s) - 1:\n    if s[i] == 51 and s[i + 1] == 55:\n        return i\n"
         "    i += 1\nreturn -1", {"": -1, "3": -1, "37": 0, "a37b": 1}),
        # Wrap pair, Euclidean mod %%, sq(E)+abs, min(a,b)+=, ++/-- expr, walrus, find ..., while sum, choose shift.
        ("v = 0\ni = 0\nwhile i < len(s):\n    j = (i + 2) % len(s)\n"
         "    v += s[i] * s[j + 1] - s[j] * s[i + 1]\n    i += 2\nif v < 0:\n    return -v\nreturn v",
         {"": 0, "1234": 0, "125338": 22, "1": byte_bounds}),
        ("v = 0\ni = 0\nwhile i < len(s):\n    v += (s[i] - 48) * (1 + 2 * (i % 2))\n"
         "    i += 1\nreturn (10 - v % 10) % 10", {"": 0, "0": 0, "\x01": 7, "123456789012": 8}),
        ("a = 0\nb = 0\ni = 0\nwhile i < len(s):\n    if a < b:\n        a += s[i] - 48\n"
         "    else:\n        b += s[i] - 48\n    i += 1\nif a > b:\n    return a\nreturn b",
         {"": 0, "1234": 6, "9119": 11}),
        (table + "v = 0\ni = 0\nwhile i < len(s):\n    k = s[i] - 48\n"
         "    if table[k] == 0:\n        v += 1\n        table[k] = 1\n    i += 1\nreturn v",
         {"": 0, "1123": 3, "/": bounds}),
        ("if len(s) != 5 or s[2] != 58:\n    return -1\nh = (s[0] - 48) * 10 + s[1] - 48\n"
         "m = (s[3] - 48) * 10 + s[4] - 48\nif h >= 24 or m >= 60:\n    return -1\nreturn h * 60 + m",
         {"": -1, "12:34": 754, "24:00": -1, "00:60": -1, "12345": -1}),
        ("x = 1\nwhile x * n % 1009 != 1:\n    x += 1\nreturn x", {1: 1, 2: 505, 5: 202, 1008: 1008}),
        ("i = 1\nv = 0\nwhile i * i <= n:\n    if n % i == 0:\n        v += i\n"
         "        if i * i < n:\n            v += n // i\n    i += 1\nreturn v",
         {-5: 0, 0: 0, 1: 1, 6: 12, 36: 91}),
        ("v = 1\ni = 1\nwhile i <= 5:\n    v = v * (n + 1 - i) // i\n    i += 1\nreturn v",
         {-1: -1, 0: 0, 5: 1, 10: 252, INT_MIN: overflow, INT_MAX: overflow}),
        ("x = n\nv = 0\nwhile x > 1:\n    if x % 2 == 0:\n        x //= 2\n"
         "    else:\n        x = 3 * x + 1\n    v += 1\nreturn v",
         {0: 0, 1: 0, 6: 8, 27: 111, INT_MAX: overflow}),
    ]
    kernels, arms, probes = [], [], []
    groups = {True: [], False: []}
    for src, expected in cases:
        task, arg = ("edit", "s") if isinstance(next(iter(expected)), str) else ("zeros", "n")
        nodes = ast.parse(src).body
        rewritten = adapter.rewrite_tree(nodes, task)
        for tree in (nodes, rewritten):
            i = len(kernels)
            kernels.append(adapter.Emitter(task, tree).render(i))
            arms.append(f"    {i} {{ q{i}({arg}) }}")
            probes.extend((i, value, want) for value, want in expected.items())
        arm = adapter.DispatchArm(task, rewritten)
        i = len(cases) * 2 + sum(map(len, groups.values()))
        groups[arm.numeric].append((i, arm))
        name = "run_num" if arm.numeric else "run_txt"
        arms.append(f"    {i} {{ {name}({i}, {arg}) }}")
        probes.extend((i, value, want) for value, want in expected.items())
    moduli = adapter._moduli(arm for group in groups.values() for _, arm in group)
    declarations, lines = adapter._constants(moduli), {}
    for numeric, entries in groups.items():
        block, indexed = adapter.dispatch(entries, numeric, moduli)
        declarations.append(block)
        lines.update(indexed)
    labels = kernels + [lines[i] for i in sorted(lines)]
    program = (
        "module generic_probe\nuse std.env (ArgView, arg_view)\nuse std.io (println)\n\n"
        + "\n\n".join([*kernels, *declarations])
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
    for mode in ("--release", "--no-opt"):
        binary = folder / ("generic_probe" + mode)
        run_checked([compiler, "build", source, mode, "--strip", "--forbid-unsafe",
                     "--no-cache", "-o", binary], folder, env, 180, f"generic build {mode}")
        for i, value, want in probes:
            result = subprocess.run([binary, str(i), str(value)], cwd=folder, env=env,
                                    capture_output=True, text=True, timeout=10)
            if isinstance(want, str):
                ok = (result.returncode == 101 and not result.stdout
                      and result.stderr.startswith(f"panic: {want} at "))
            else:
                ok = result.returncode == 0 and not result.stderr and result.stdout == f"{want}\n"
            if not ok:
                fail(f"{mode} {labels[i]} input={value!r} expected={want!r} got {result}")
        print(f"generic original/rewritten/dispatch probes: {len(probes)} passed ({mode})", flush=True)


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
    if env != upstream_run.ENV:
        fail("suite environment differs from the pinned collector")
    for extra, (label, checks, size, sha) in enumerate(BATCHES):
        answers = mismatches = count = 0
        trials = list(batches(bool(extra)))
        content = [[i, task, inputs, want.decode()] for i, task, inputs, want, _ in trials]
        if len(trials) != checks or digest(json.dumps(content, separators=(",", ":")).encode()) != sha:
            fail(f"changed Edition {EDITION} inputs or answers: {label}")
        for index, task, inputs, want, timeout in trials:
            argv, options = launch_inputs([str(index), *inputs], env, channel)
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
    from evaluation.matched import run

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
    launches, total = verify_official(binary, folder, run.ENV)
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


def panic_signature(stderr, frames=None):
    # Locate the originating kernel even when a checked access traps in
    # byte_at. The dispatch's source line identifies the actual selected arm.
    msg = re.match(rb"panic: (.+?) at [^\n]+:\d+ in \w+\n", stderr)
    kernel = re.search(rb"^  #\d+ (q\d+|run_num|run_txt) \(suite\.swt:(\d+)\)$", stderr, re.M)
    if not msg or not kernel:
        return None
    key = (frames.get((kernel[1], int(kernel[2]))) if frames is not None
           else kernel[1] if kernel[1].startswith(b"q") else None)
    return (msg[1], key) if key is not None else None


def same_result(new, baseline, frames, baseline_frames=None):
    rcn, outn, errn = new
    rcb, outb, errb = baseline
    if rcn != rcb or outn != outb:
        return False
    if rcn == 0:
        return errn == errb == b""
    if rcn != 101:
        return False
    signature = panic_signature(errn, frames)
    return signature is not None and signature == panic_signature(errb, baseline_frames)


def verify_edge_differential(new_binary, baseline_binary, env, source, baseline_frames=None):
    from evaluation.matched.cases import NUMERIC, TASKS

    # Keep the fingerprint independent of source paths, line numbers and
    # ASLR. A successful comparison includes exact output or the checked
    # panic reason and kernel. Record both drivers' output on buffered panics.
    observations = hashlib.sha256()
    frames = parse_reference(source)[3]

    def record(args, result, mapping=frames):
        status, out, err = result
        sig = panic_signature(err, mapping) if status == 101 else None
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
            if not same_result(new, base, frames, baseline_frames):
                mismatches += 1
                if mismatches <= 20:
                    print(f"EDGE MISMATCH q{index} {task} input={value!r} "
                          f"new={new!r} base={base!r}", flush=True)
    driver_bad = 0
    for args in DRIVER_CASES:
        new = run_edge(new_binary, args, env)
        base = run_edge(baseline_binary, args, env)
        record(args, new)
        if not same_result(new, base, frames, baseline_frames):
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
    for task, first, last, reason in (
            ("root", "3", str(INT_MAX), b"integer overflow"),
            ("coins", "0", "257", b"index out of bounds"),
            ("edit", "a", "a" * 514, b"index out of bounds")):
        index = str(list(TASKS).index(task))
        args = [index, first, last]
        for binary, mapping in ((new_binary, frames), (baseline_binary, baseline_frames)):
            rc, out, err = run_edge(binary, args, env)
            record(args, (rc, out, err), mapping)
            if (rc, out, panic_signature(err, mapping)) != (101, b"", (reason, f"q{index}".encode())):
                fail(f"unexpected buffered panic for {task}: {binary} {rc} {out!r} {err!r}")
    print("multi-input panics: 3 matching traps and identical buffered output")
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
    parser.add_argument("--baseline", type=Path,
                        help="also compare against the exact Edition 17 Sweat suite executable")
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
        from evaluation.matched import run

        source = verify_interface_and_source(adapter, options.archive, compiler)
        new_binary, new_folder = build_new(adapter, compiler, work, env)
        verify_generic_probes(adapter, compiler, work, env)
        baseline_binary, _, baseline_frames = build_baseline(compiler, work, env)
        verify_official(new_binary, new_folder, run.ENV)
        verify_heap_budget(source, compiler, work, env)
        verify_edge_differential(new_binary, baseline_binary, run.ENV, source, baseline_frames)
        if options.baseline:
            published = options.baseline.resolve()
            require_file(published, BASELINE_BINARY)
            verify_edge_differential(new_binary, published, run.ENV, source, baseline_frames)
            require_file(published, BASELINE_BINARY)
        print(f"ALL CHECKS PASSED (work={work})", flush=True)
    finally:
        if temporary is not None:
            temporary.cleanup()


if __name__ == "__main__":
    main()
