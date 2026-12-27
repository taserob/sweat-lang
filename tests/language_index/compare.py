#!/usr/bin/env python3
"""Measure Sweat and six native Edition 16 reference suites on one Linux CPU.

An optional repeatable ``--extra NAME`` widens the field to further Edition 16
entries whose executable or interpreter tool matches the archive SHA exactly
(see README.md). The default field is unchanged.

``--preflight-only`` runs every pre-timing check for the selected field --
sources, tokens and tools, equal-length staging under ``work/NNN/suite`` and
``verify_official`` for each staged suite -- writes ``preflight.json`` and
exits without entering timed collection (no meter/peak runs, host sampler,
CPU pinning, ``rows.jsonl`` or timed ``report.json``). It cannot be combined
with ``--observe``; ``--recompile`` also builds, differentially checks,
stages and officially checks the recompiled Sweat entry. See README.md.

Requires a trusted read-only Language Index checkout, the published archive,
matching binaries and cached tokenizers. All measurements are local. See README.md.
"""

import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import gzip
from itertools import zip_longest
import json
import os
from pathlib import Path
import platform
import random
import re
import shlex
import shutil
import subprocess
from unittest.mock import patch

import verify
from verify import EDITION, digest, require_file

ARCHIVE_SHA = "104730f27897c5b0f1bc05e0ffa82212826034a1fb48ec37dadd3367896cd27d"
# Additional files outside the collector's protocol manifest.
SCORING = {
    "analysis.py": "d39a1f4349ae26def7cedbca8a4fa50e3d57823309332961f895c4aa673b26b0",
    "score.py": "0af9f98db063cace1f9f87fe09b2192b28636ef68900001aed6bedfc8078f90f",
    "tokens.py": "e53b152ee3a3e61dc37462b59b5e1ce2cf0fb50f117c9b6eb48952ef096e4c48",
    "tokens.json": "e4e9aaf24bdee8e05ae755fd4d88347f50ecdf607584ff7448e8e03a1b64dbda",
}
# The optional host sampler is outside the timed collector's manifest.
SAMPLER_SHA = "76bb2ddfa795709f20d0505ab9a7b0638def5cec2f53ae2e0586758748303171"
REFERENCES = ("C", "Metal", "BuildLang", "Omega", "H0", "Sweat")
CANDIDATE = "Sweat-candidate"
RECOMPILED = "Sweat-recompiled"
RANKED = ("C", "Metal", "BuildLang", "Omega", "H0", CANDIDATE)
# Three digits cover all 103 archive entries plus both local builds.
MAX_FIELD = 105
NATIVE = "native"
INTERPRETER = "interpreter"
_EXTRA_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .+()#/\-]*")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_TOOL_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+\-]*")
_RUN_TOKEN = re.compile(r"[A-Za-z0-9_./+@=,\-]+")
_NATIVE_RUN = re.compile(r"\./[A-Za-z0-9][A-Za-z0-9_./\-]*")
# A JVM class name is not a filename. Accept only these complete upstream
# argument vectors; in particular, never take arbitrary classpaths or VM flags.
JVM_LAUNCHES = {
    "Java": (("java", "-cp", ".", "Suite"), "Suite.java", "Suite.class"),
    "Kotlin": (("java", "-jar", "suite.jar"), "Suite.kt", "suite.jar"),
    "Scala": (("java", "-cp", ".:scala-library.jar", "Suite"), "Suite.scala", "Suite$.class"),
}
# Keep Guile's expression as one fixed argv element. It may load only the
# compiled file in the staged directory, never a user-supplied expression.
SCHEME_LAUNCH = (("guile", "--no-auto-compile", "-c", '(load-compiled "./suite.go")'),
                 "Suite.scm", "suite.go")
# Upstream pins the Scala object and library but omits the static main
# forwarder. This additional pin is from two identical scalac 3.10.1 builds
# of the archived Suite.scala. Keep its provenance separate in the report.
SCALA_FORWARDER_SHA = "ff1c0a91f9865930e4958e01de3c10e66ef0c1243450254da942ea59214e04f4"
# The native Ultraviolet suite uses an $ORIGIN runpath. These are the
# linux/lib files from the compiler's 0.4.0-alpha release, independently
# pinned here because the archive records only the suite's own hash.
ULTRAVIOLET_RUNTIME = {
    "libUltravioletRTSupport.so": "8d83c4dfab4502776b3b6fd4e866def6a1738fdb20dc32432b6efb1f10c5885c",
    "libicui18n.so.72": "6ff8ea51aebfa7b77587a4ac3b691e894263e08a2e9d93b636f0d276e4dcaeb2",
    "libicuuc.so.72": "6ae74e03d74c29774be16f877aeba4b8c347ea83d8cb43b730fd283e205b375e",
    "libicudata.so.72": "5f572a055d6410ab50fc45770d529109dcc4fe8888f3b2834f76730ff19ebf58",
    "icudt72l.dat": "d201aaa64229f5d2f418d1934c971fb281ce282e10858be889489f9402d45fe8",
}


def ranked_field(extras=()):
    """Ranked names in report order: the default field, then any extras."""
    return (*RANKED, *tuple(extras))


def validate_extra_names(names):
    """Refuse duplicate, colliding, or unsafe ``--extra`` names before any I/O."""
    names = tuple(names or ())
    if len(set(names)) != len(names):
        verify.fail("duplicate --extra name")
    for name in names:
        if (not isinstance(name, str) or not name or name != name.strip()
                or _CONTROL.search(name) or ".." in name.split("/")
                or name in REFERENCES
                or name in (CANDIDATE, RECOMPILED)
                or not _EXTRA_NAME.fullmatch(name)):
            verify.fail(f"unsupported extra name: {name!r}")
    return names


# Cache keys and asset digests for the Edition 16 tiktoken release. Validate
# before loading: the library can otherwise unlink corrupt entries and retry.
TOKEN_FILES = {
    "o200k_base": ("fb374d419588a4632f3f557e76b4b70aebbca790",
                   "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d"),
    "cl100k_base": ("9b5ad71b2ce5302211f9c61530b329a4922fc6a4",
                    "223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7"),
    "p50k_base": ("ec7223a39ce59f226a68acc30dc1af2788490e15",
                  "94b5ca7dff4d00767bc256fdd1b27e5b17361d7b8a5f968547f9f23eb70d2069"),
}


def check_reference_files(index, archive, binaries):
    from evaluation.matched import catalogue, run, toolchains

    old = Path.cwd()
    try:
        os.chdir(index)  # protocol() reads observer sources relative to the checkout
        protocol = run.protocol(EDITION)
    finally:
        os.chdir(old)
    if (archive["protocol"] != protocol or run.ENV != archive["env"]
            or len(archive["entries"]) + 2 != MAX_FIELD):
        verify.fail(f"collector protocol, field or environment differs from Edition {EDITION}")
    for name in ("meter", "peak"):
        require_file(binaries / name, archive[name])
    for name in REFERENCES:
        entry = archive["entries"][name]
        sources = {k: digest(v.encode()) for k, v in toolchains.files(name, EDITION).items()}
        if sources != entry["sources"] or entry["artifact"] != entry["tool"]:
            verify.fail(f"{name}: source or executable identity mismatch")
        # The catalogue's channel() also locates build toolchains. For
        # prebuilt, hash-verified suites require plain argv with no overrides.
        module = toolchains.CATALOGUE.get(name)
        channel = catalogue.deliver(getattr(module, "INPUT", "argv"), ["0"])
        if (entry["run"] != "./suite" or channel != (["0"], b"", {})
                or getattr(module, "RUN_ENV", {})):
            verify.fail(f"{name}: unsupported launch options")
        require_file(binaries / name, entry["artifact"])


def _resolve_tool(token, binaries, name, entry):
    """Exact archived tool for an interpreter extra: pinned file or PATH.

    A file named ``<tool>`` in --bin-dir, when present, must match. Otherwise
    the bare tool name is resolved on PATH and must match the archive tool SHA.
    No shell lookup or user-supplied command is involved.
    """
    pinned = binaries / token
    if pinned.exists() or pinned.is_symlink():
        if not pinned.is_file() or digest(pinned.read_bytes()) != entry["tool"]:
            verify.fail(f"{name}: tool {token} in --bin-dir does not match the Edition {EDITION} tool SHA")
        if not os.access(pinned, os.X_OK):
            verify.fail(f"{name}: tool {token} in --bin-dir is not executable; chmod +x your collected copy")
        return pinned
    found = shutil.which(token)
    if not found:
        verify.fail(f"{name}: unsupported extra: tool {token!r} not found on PATH or in --bin-dir")
    tool = Path(found)
    if not tool.is_file() or digest(tool.read_bytes()) != entry["tool"]:
        verify.fail(f"{name}: tool {token} does not match the Edition {EDITION} tool SHA")
    return tool.resolve()


def _fixed_launch(name, entry, tokens, files, binaries):
    scheme = name == "Scheme"
    launch, source, artifact = SCHEME_LAUNCH if scheme else JVM_LAUNCHES[name]
    if tuple(tokens) != launch or tuple(files) != (source,):
        kind = "Guile" if scheme else "JVM"
        verify.fail(f"{name}: unexpected {kind} launch or source")
    tool = _resolve_tool(launch[0], binaries, name, entry)
    folder = binaries / "artifacts" / name
    compiled = folder / artifact
    require_file(compiled, entry["artifact"])
    companions = {}
    if name == "Scala":
        if not entry.get("library"):
            verify.fail("Scala: missing archived library hash")
        companions = {
            "scala-library.jar": {"sha256": entry["library"], "origin": "archive.library"},
            "Suite.class": {"sha256": SCALA_FORWARDER_SHA, "origin": "scalac 3.10.1 rebuild"},
        }
        for filename, pin in companions.items():
            require_file(folder / filename, pin["sha256"])
    return dict(kind=INTERPRETER, tool=tool, prefix=tokens[1:], sources=files,
                artifact_file=artifact, compiled=compiled, companions=companions)


def _interpreter(name, entry, module, tokens, files, binaries):
    """Accept a literal tool command with one named, hash-pinned payload.

    Ordinary interpreters run a single source. Catalogue entries can supply
    companion sources and a separate compiled artifact. Keep all staged
    files flat, with the name 'suite' reserved for the tool symlink.
    """
    if len(tokens) < 2 or "/" in name and module is not None:
        verify.fail(f"{name}: unsupported interpreter launch")
    if any(not _TOOL_TOKEN.fullmatch(path) or path == "suite" for path in files):
        verify.fail(f"{name}: unsafe or reserved staged filename")
    if module is None and (name in JVM_LAUNCHES or name == "Scheme"):
        return _fixed_launch(name, entry, tokens, files, binaries)
    launcher, *prefix = tokens
    if module is not None:
        if tokens != module.LAUNCH or module.NAME != name:
            verify.fail(f"{name}: launch differs from catalogue")
        artifact = module.ARTIFACT
    elif len(files) == 1:
        artifact = next(iter(files))
    else:
        verify.fail(f"{name}: no unique source artifact")
    if not _TOOL_TOKEN.fullmatch(artifact) or artifact == "suite":
        verify.fail(f"{name}: unsafe or reserved staged filename")
    if any(not _RUN_TOKEN.fullmatch(t) or t.startswith("/") or ".." in t.split("/") for t in prefix):
        verify.fail(f"{name}: unsafe launcher argument")
    if sum(t in (artifact, "./" + artifact) for t in prefix) != 1:
        verify.fail(f"{name}: launcher must name the artifact exactly once")
    if launcher.startswith("{tools}/"):
        if (module is None or launcher != "{tools}/" + module.TOOL
                or any(not _TOOL_TOKEN.fullmatch(part) for part in module.TOOL.split("/"))
                or module.DIGEST != entry["tool"]):
            verify.fail(f"{name}: catalogue tool path or digest mismatch")
        tool = binaries / "tools" / name / module.TOOL
        require_file(tool, entry["tool"])
        if not os.access(tool, os.X_OK):
            verify.fail(f"{name}: catalogue tool is not executable")
    elif _TOOL_TOKEN.fullmatch(launcher):
        tool = _resolve_tool(launcher, binaries, name, entry)
    else:
        verify.fail(f"{name}: unsupported interpreter path")
    compiled = None
    if artifact in files:
        if entry["sources"][artifact] != entry["artifact"]:
            verify.fail(f"{name}: source artifact mismatch")
    else:
        compiled = binaries / "artifacts" / name / artifact
        require_file(compiled, entry["artifact"])
    return dict(kind=INTERPRETER, tool=tool, prefix=prefix, sources=files,
                artifact_file=artifact, compiled=compiled)


def classify_extras(names, archive, binaries):
    """Check sources, protocol, launch, tool and artifact before running any suite."""
    from evaluation.matched import toolchains

    descriptors = []
    for name in validate_extra_names(names):
        if name not in archive.get("entries", {}):
            verify.fail(f"{name}: not an Edition {EDITION} entry")
        entry = archive["entries"][name]
        files = toolchains.files(name, EDITION)
        if {k: digest(v.encode()) for k, v in files.items()} != entry["sources"]:
            verify.fail(f"{name}: source mismatch with the published build")
        if toolchains.plan(name, EDITION).get("run") != entry["run"]:
            verify.fail(f"{name}: unsupported extra: launch differs from upstream build metadata")
        module = toolchains.CATALOGUE.get(name)
        channel = getattr(module, "INPUT", "argv")
        if channel not in ("argv", "stdin", "env") or getattr(module, "RUN_ENV", {}):
            verify.fail(f"{name}: unsupported catalogue channel or environment override")
        try:
            tokens = shlex.split(entry["run"])
        except ValueError:
            verify.fail(f"{name}: unsupported extra: unparseable launch command")
        if entry["artifact"] == entry["tool"]:
            if (len(tokens) != 1 or not _NATIVE_RUN.fullmatch(tokens[0])
                    or ".." in tokens[0].split("/")):
                verify.fail(f"{name}: unsupported extra: native launch is not a single ./ path")
            if "/" in name or "\\" in name:
                verify.fail(f"{name}: unsupported extra: name cannot be a --bin-dir filename")
            require_file(binaries / name, entry["artifact"])
            launch = dict(kind=NATIVE, binary=binaries / name)
            if name == "Ultraviolet":
                companions = {}
                for filename, sha in ULTRAVIOLET_RUNTIME.items():
                    require_file(binaries / "artifacts" / name / filename, sha)
                    companions[filename] = {"sha256": sha, "origin": "Ultraviolet 0.4.0-alpha linux/lib"}
                launch["companions"] = companions
        else:
            launch = _interpreter(name, entry, module, tokens, files, binaries)
        descriptors.append(dict(name=name, entry=entry, run=entry["run"], channel=channel, **launch))
    return tuple(descriptors)


def preflight_conflict(preflight_only, observe):
    """Return a CLI error message for an ill-defined flag combo, else None.

    ``--observe`` samples host conditions around *timed* launches. A
    preflight run never enters timed collection, so there is nothing for
    the sampler to bracket; combining the flags is refused before any I/O
    instead of silently ignoring ``--observe``. ``--recompile`` is allowed
    with ``--preflight-only``: the recompiled entry is built, edge-checked,
    staged and put through ``verify_official`` like every other entry.
    """
    if preflight_only and observe:
        return ("--observe cannot be combined with --preflight-only: preflight never "
                "enters timed collection, so there are no timed launches for the "
                "host sampler to bracket")
    return None


def interpreter_details(descriptor):
    entry = descriptor["entry"]
    info = dict(tool=str(descriptor["tool"]), tool_sha256=entry["tool"],
                artifact_file=descriptor["artifact_file"], artifact_sha256=entry["artifact"],
                sources=entry["sources"])
    if len(descriptor["sources"]) == 1:
        info["source_file"] = next(iter(descriptor["sources"]))
    if descriptor.get("companions"):
        info["companions"] = descriptor["companions"]
    return info


def describe_extras(extras):
    """Report rows for ``--extra`` descriptors, as in the timed report."""
    described = []
    for descriptor in extras:
        item = dict(name=descriptor["name"], kind=descriptor["kind"], run=descriptor["run"],
                    channel=descriptor["channel"])
        if descriptor["kind"] == INTERPRETER:
            item.update(interpreter_details(descriptor))
        elif descriptor.get("companions"):
            item["companions"] = descriptor["companions"]
        described.append(item)
    return described


def stage_builds(builds, descriptors, archive, work, out, records):
    """Stage every selected suite at an equal-length ``work/NNN/suite`` path.

    Copies native binaries (read-only) and, for interpreter extras, writes
    the generated source beside a ``suite`` symlink to the tool at its
    original location. Verifies each staged executable (and interpreter
    source) against the archive tool/artifact SHA and refuses on any
    argv[0]/cwd length difference. Launches nothing; callers run
    ``verify_staged`` (and, for a timed run, only then ``collect``).
    Returns ``(artifacts, launch_map)`` in ``builds`` order.
    """
    artifacts, launch_map = {}, {}
    expected_lengths = None
    for i, (name, binary) in enumerate(builds.items()):
        if i >= MAX_FIELD:
            verify.fail("comparison field exceeds the published field plus two local builds")
        # Same length argv[0] and directory for every suite: even a small
        # difference in argument bytes can cross a stack page boundary.
        exe = work / f"{i:03d}" / "suite"
        exe.parent.mkdir()
        descriptor = descriptors.get(name, {})
        interpreted = descriptor.get("kind") == INTERPRETER
        tool_args = ()
        if interpreted:
            for filename, text in descriptor["sources"].items():
                source_path = exe.parent / filename
                source_path.write_bytes(text.encode())
                require_file(source_path, descriptor["entry"]["sources"][filename])
            payload = exe.parent / descriptor["artifact_file"]
            if descriptor["compiled"] is not None:
                shutil.copyfile(descriptor["compiled"], payload)
            require_file(payload, descriptor["entry"]["artifact"])
            # Keep the interpreter at its original location to find its libraries.
            exe.symlink_to(binary)
            tool_args = descriptor["prefix"]
        else:
            shutil.copyfile(binary, exe)
            exe.chmod(0o555)
        companions = descriptor.get("companions", {})
        if companions:
            folder = descriptor["compiled"].parent if interpreted else binary.parent / "artifacts" / name
            for filename, pin in companions.items():
                companion = exe.parent / filename
                shutil.copyfile(folder / filename, companion)
                require_file(companion, pin["sha256"])
        sha = digest(exe.read_bytes())
        if name in archive["entries"] and sha != archive["entries"][name]["tool"]:
            verify.fail(f"{name}: changed executable")
        artifacts[name] = {"sha256": sha, "bytes": exe.stat().st_size, "argv0": str(exe),
                           "path": str(exe.relative_to(out)), "cwd": str(exe.parent),
                           "source_sha256": records[name]["sha256"]}
        if interpreted:
            artifacts[name].update(kind=INTERPRETER, run=descriptor["run"],
                                   **interpreter_details(descriptor))
        elif companions:
            artifacts[name].update(kind=NATIVE, run=archive["entries"][name]["run"],
                                   companions=companions)
        launch_map[name] = [exe, *tool_args]
        lengths = (len(os.fsencode(str(exe))), len(os.fsencode(str(exe.parent))))
        if expected_lengths is None:
            expected_lengths = lengths
        elif lengths != expected_lengths:
            verify.fail(f"{name}: staged argv[0]/cwd lengths {lengths} differ from "
                        f"earlier suites {expected_lengths}")
    return artifacts, launch_map


def verify_staged(launch_map, env, channels):
    """Run ``verify_official`` for every staged suite. Never times anything."""
    launches = checked = 0
    for name, launch in launch_map.items():
        exe, *tool_args = launch
        print(f"checking {name}", flush=True)
        n, answers = verify.verify_official(exe, exe.parent, env, tool_args=tuple(tool_args),
                                           channel=channels.get(name, "argv"))
        launches += n
        checked += answers
    return launches, checked


def require_staged_unchanged(launch_map, descriptors, artifacts, binaries, archive):
    """Re-hash staged executables/sources and the meter/peak observers."""
    for name, (exe, *_) in launch_map.items():
        require_file(exe, artifacts[name]["sha256"])
        descriptor = descriptors.get(name, {})
        if descriptor.get("kind") == INTERPRETER:
            for filename, sha in descriptor["entry"]["sources"].items():
                require_file(exe.parent / filename, sha)
            require_file(exe.parent / descriptor["artifact_file"], descriptor["entry"]["artifact"])
        for filename, pin in descriptor.get("companions", {}).items():
            require_file(exe.parent / filename, pin["sha256"])
    for name in ("meter", "peak"):
        require_file(binaries / name, archive[name])


def check_tokenizer_cache(directory):
    if not directory or not Path(directory).is_dir():
        verify.fail("set TIKTOKEN_CACHE_DIR to a populated cache")
    for filename, sha in TOKEN_FILES.values():
        require_file(Path(directory) / filename, sha)


def archive_harness(out):
    """Preserve a runnable snapshot with verify.py's relative imports intact."""
    files = (Path(__file__), Path(verify.__file__), verify.ADAPTER_PATH,
             verify.HERE / "test_sweat.py", verify.HERE.parent / "elf_checks.py")
    hashes = {}
    for path in files:
        copy = out / "harness" / path.resolve().relative_to(verify.HERE.parent)
        copy.parent.mkdir(parents=True, exist_ok=True)
        data = path.read_bytes()
        copy.write_bytes(data)
        hashes[path.name] = digest(data)
    return hashes


def host_sampler(index, out, cpu, period=None):
    modules = {name: digest((index / "evaluation/observe" / name).read_bytes())
               for name in ("__init__.py", "devices.py", "report.py", "sample.py", "worker.py")}
    if digest(json.dumps(modules, sort_keys=True).encode()) != SAMPLER_SHA:
        verify.fail("host sampler differs from the pinned checkout")
    from evaluation.observe import Capture
    options = {} if period is None else {"period": period}
    return Capture(out / "conditions.json", exclude=[cpu], **options)


def check_measured_source(name, full, archived):
    """Link the scorer's complete text to the archived build inputs."""
    from evaluation.matched import toolchains

    files = toolchains.files(name, EDITION)
    if {path: digest(text.encode()) for path, text in files.items()} != archived:
        verify.fail(f"{name}: source mismatch with the published build")
    if name in REFERENCES and len(files) != 1:
        verify.fail(f"{name}: expected a single reference source")
    # Some ports count only the primary file (Rust); others count every
    # file in generator order with exactly one newline between files (Truss).
    if full not in files.values() and full != "\n".join(files.values()):
        verify.fail(f"{name}: measured text differs from the verified source files")


def token_counts(adapter, source, archive, extras=()):
    import tiktoken
    import tiktoken.load
    from evaluation.matched import ports, tokens

    data = json.loads(tokens.FILE.read_text())
    if data["version"] != tiktoken.__version__ or tuple(data["encodings"]) != tokens.ENCODINGS:
        verify.fail(f"use the Edition {EDITION} tiktoken version and encodings")
    if tuple(TOKEN_FILES) != tokens.ENCODINGS:
        verify.fail("unexpected tokenizer asset list")
    check_tokenizer_cache(os.environ.get("TIKTOKEN_CACHE_DIR"))
    # A cache miss must never silently trigger a network download.
    with patch.object(tiktoken.load, "read_file", side_effect=SystemExit(
            "missing tokenizer data; set TIKTOKEN_CACHE_DIR to a populated cache")):
        codecs = [tiktoken.get_encoding(name) for name in tokens.ENCODINGS]

    def count(text):
        return [len(codec.encode_ordinary(text)) for codec in codecs]

    def record(full, kernels):
        if kernels.keys() != tokens.TASKS.keys() or any(full.count(k) != 1 for k in kernels.values()):
            verify.fail("expected exactly one copy of each kernel in the measured source")
        return {"sha256": digest(full.encode()), "complete": count(full),
                "tasks": {task: count(text) for task, text in kernels.items()}}

    records = {}
    for name in (*REFERENCES, *tuple(extras)):
        kernels = {task: ports.kernel(name, task, i) for i, task in enumerate(tokens.TASKS)}
        full = ports.source(name)
        check_measured_source(name, full, archive["entries"][name]["sources"])
        records[name] = record(full, kernels)
        if records[name] != data["records"].get(name):
            verify.fail(f"{name}: source or token counts differ from the published build")
    records[CANDIDATE] = record(source, adapter.kernels())
    return records, tiktoken.__version__


def measure(prefix, meter, peak, args, wanted, env, trial, channel):
    from evaluation.matched.run import resident

    argv, options = verify.launch_inputs(args, env, channel)
    cmd = [str(prefix[0]), *prefix[1:], *argv]
    options["cwd"] = prefix[0].parent
    with trial:
        p = subprocess.run([meter, *cmd], **options, capture_output=True, check=True, timeout=20)
    warning, sep, stats = p.stderr.rpartition(b"\nKERN_TIME ")
    if warning or not sep or p.stdout != wanted:
        verify.fail(f"timed launch failed: {prefix[0]} q{args[0]} {p.stderr[:300]!r}")
    start, end, _, user, system, _, minor, major, switches, status = map(int, stats.split())
    if status or end <= start or user + system <= 0:
        verify.fail(f"invalid timer result: {stats!r}")
    rss = resident(peak, cmd, wanted, **options)
    return [end - start, user + system, rss, minor, major, switches, digest(p.stdout)]


def schedule(field, extras=()):
    from evaluation.matched import run

    field = tuple(field)
    references = {*REFERENCES, *validate_extra_names(extras)}
    if (len(field) != len(set(field)) or len(field) > MAX_FIELD
            or not references.issubset(field) or CANDIDATE not in field
            or set(field) - references - {CANDIDATE, RECOMPILED}):
        verify.fail("incomplete or unsupported comparison field")
    for session, task, block, order, args, expected in run.schedule(EDITION):
        # Retain the relative order of references in the published design.
        # Insert local builds once per pair, then reverse the entire pair.
        reference_order = [n for n in order if n in references]
        if block == -1 or block % 2 == 0:
            names = reference_order.copy()
            rng = random.Random(f"local/{session}/{task}/{block}")
            for name in field:
                if name not in references:
                    names.insert(rng.randrange(len(names) + 1), name)
        else:
            names.reverse()
        if ([n for n in names if n in references] != reference_order or len(names) != len(field)
                or set(names) != set(field) or len(args) != 161 or expected.count(b"\n") != 160):
            verify.fail(f"invalid schedule: {session} {task} {block}")
        for name in names:
            yield [session, task, block, name], args, expected


def check_rows(rows, field, extras=()):
    """Verify raw observations against the exact schedule, including warmups."""
    from evaluation.matched import run

    count = 0
    for row, trial in zip_longest(rows, schedule(field, extras)):
        if row is None or trial is None or len(row) != len(run.FIELDS):
            verify.fail("incomplete or extra trial data")
        key, _, expected = trial
        if (row[:4] != key or row[-1] != digest(expected)
                or any(type(v) is not int or v < 0 for v in row[4:-1]) or not all(row[4:7])):
            verify.fail(f"invalid observation, order or answer digest for {key}")
        count += 1
    if count != 2 * verify.OFFICIAL_TASKS * len(field) * (run.BLOCKS + 1):
        verify.fail("unexpected trial count")


def collect(launches, binaries, log_path, env, observer, extras, channels):
    rows = []
    answers = 0
    with log_path.open("x") as log:
        for key, args, expected in schedule(launches, extras):
            _, task, block, name = key
            trial = observer.trial(name, task, block) if observer else nullcontext()
            values = measure(launches[name], binaries / "meter", binaries / "peak",
                             args, expected, env, trial, channels.get(name, "argv"))
            row = [*key, *values]
            rows.append(row)
            log.write(json.dumps(row) + "\n")
            if key[2] >= 0:
                answers += len(args) - 1
    return rows, answers


def sensitivity(rows, records, tasks, ranked=None):
    """Recompute session scores and family omissions before display rounding."""
    from evaluation.matched import analysis, score

    ranked = RANKED if ranked is None else tuple(ranked)
    samples = analysis.session_costs(rows)
    sessions = {}
    for s in (1, 2):
        costs = {t: {n: samples[s, t, n] + records[n]["tasks"][t] for n in ranked} for t in tasks}
        points = score.index(costs)["overall"]
        sessions[s] = dict(overall=points, ranks=score.positions(points))

    families = {
        f: {n: score.average(score.program(tasks[t][n], tasks[t]["C"]) for t in members)
            for n in ranked}
        for f, members in analysis.FAMILIES.items()
    }
    margins = {}
    for name in ranked:
        if name == CANDIDATE:
            continue
        gaps = [v[CANDIDATE][0] - v[name][0] for v in families.values()]
        omitted = [sum(gaps[:i] + gaps[i + 1:]) / (len(gaps) - 1) for i in range(len(gaps))]
        margins[name] = [min(omitted), max(omitted)]
    return dict(sessions=sessions, candidate_minus_reference_omit_one_family=margins)


def summarize(rows, records, extras=()):
    from evaluation.matched import analysis, score

    summary = analysis.fold(rows, field=records, compare_all=True)
    # Extend the measured costs with the same per-program token columns as
    # tokens.extend(). The upstream function only accepts published names.
    for name, record in records.items():
        for task, counts in record["tasks"].items():
            summary["tasks"][task][name].extend(counts)
        for i in range(len(record["complete"])):
            costs = []
            for family, members in analysis.FAMILIES.items():
                cost = analysis.geo(record["tasks"][t][i] for t in members)
                summary["families"][family][name].append(cost)
                costs.append(cost)
            summary["overall"][name].append(analysis.typical(costs))
    points = score.index(summary["tasks"])
    if points["overall"]["C"] != [50.0] * 4 or None in points["overall"].values():
        verify.fail("invalid anchor or incomplete scores")
    # Historical Sweat and the recompiled source are diagnostic controls.
    # Recompute the leave-one-family-out ranges without ranking Sweat twice.
    ranked_names = ranked_field(extras)
    if any(name not in records for name in ranked_names):
        verify.fail("incomplete ranked field")
    ranked = score.index({t: {n: row[n] for n in ranked_names} for t, row in summary["tasks"].items()})
    ranks = score.positions(ranked["overall"])
    points["rankRange"] = ranked["rankRange"]
    for name in sorted(records, key=lambda n: ranks.get(n, len(records))):
        costs = " ".join(f"{v:.4f}" for v in summary["overall"][name])
        print(name, points["overall"][name], costs, points["rankRange"].get(name, "diagnostic"))
    statistics = dict(scope="local elapsed time", field=list(records), families=len(analysis.FAMILIES),
                      pair_orientation="[a, b, test]: ratio a/b; wins count families where a is faster",
                      comparisons_to_C=len(summary["tests"]), exploratory_pairs=len(summary["pairs"]))
    return dict(index=points, ranks=ranks, statistics=statistics, rank_scope="local subset",
                ranked_field=list(ranked_names), baseline="C",
                sensitivity=sensitivity(rows, records, summary["tasks"], ranked_names),
                diagnostics=[name for name in records if name not in ranks],
                costs=summary["overall"], families=summary["families"],
                tasks=summary["tasks"], tests=summary["tests"], pairs=summary["pairs"])


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("index", "archive", "bin-dir", "compiler", "out"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--cpu", type=int, help="logical CPU (defaults to the first allowed CPU)")
    parser.add_argument("--extra", action="append", default=[], metavar="NAME",
                        help="also measure an Edition 16 entry by exact archive name (repeatable): "
                             "a native suite binary named NAME in --bin-dir with the archive artifact SHA, "
                              "or an interpreter with matching tool and artifact SHAs; see README.md")
    parser.add_argument("--recompile", action="store_true",
                        help="also build Edition 16's unchanged Sweat source with the new compiler; "
                             "with --preflight-only, also stage and officially check that entry without timing")
    parser.add_argument("--observe", action="store_true",
                        help="sample local host conditions, including visible process names, with the upstream observer; "
                             "incompatible with --preflight-only (there are no timed launches to sample)")
    parser.add_argument("--observe-ms", type=int, metavar="MS",
                        help="set the --observe interval to 250..60000 ms (upstream default: 1000)")
    parser.add_argument("--preflight-only", action="store_true",
                        help="run every pre-timing check for the selected field (sources, tokens, tools, "
                             "equal-length staging and verify_official per suite), write preflight.json and exit "
                             "without timed collection; incompatible with --observe")
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    conflict = preflight_conflict(args.preflight_only, args.observe)
    if conflict:
        parser.error(conflict)
    if args.observe_ms is not None and (not args.observe or not 250 <= args.observe_ms <= 60000):
        parser.error("--observe-ms requires --observe and an interval of 250..60000 ms")
    allowed = os.sched_getaffinity(0)
    cpu = min(allowed) if args.cpu is None else args.cpu
    if cpu not in allowed:
        parser.error("choose one logical CPU inside the process affinity mask")
    index, binaries, compiler = args.index.resolve(), args.bin_dir.resolve(), args.compiler.resolve()
    out = args.out.resolve()
    if out.exists() or out.is_relative_to(index):
        verify.fail("choose a new output directory outside the Language Index checkout")
    require_file(args.archive, ARCHIVE_SHA)
    with gzip.open(args.archive) as stream:
        archive = json.load(stream)
    for name, sha in SCORING.items():
        require_file(index / "evaluation/matched" / name, sha)
    work = out / "work"
    work.mkdir(parents=True)
    harness = archive_harness(out)
    env = verify.work_environment(work)
    adapter = verify.load_adapter(index)
    from evaluation.matched import run, tokens

    check_reference_files(index, archive, binaries)
    extras = classify_extras(args.extra, archive, binaries)
    extra_names = tuple(descriptor["name"] for descriptor in extras)
    if len(REFERENCES) + 1 + (1 if args.recompile else 0) + len(extra_names) > MAX_FIELD:
        verify.fail("comparison field exceeds the published field plus two local builds")
    source = verify.verify_interface_and_source(adapter, None, compiler)
    records, tokenizer_version = token_counts(adapter, source, archive, extra_names)
    compiler_sha = digest(compiler.read_bytes())
    shutil.copy(compiler, out / "harness/sweat")
    require_file(out / "harness/sweat", compiler_sha)
    version = verify.run_checked([compiler, "--version"], work, env, 30, "compiler version")
    builds = {name: binaries / name for name in REFERENCES}
    builds[CANDIDATE], _ = verify.build_new(adapter, compiler, work, env)
    differential = None
    if args.recompile:
        builds[RECOMPILED], _ = verify.build_baseline(compiler, work, env)
        records[RECOMPILED] = records["Sweat"]
        differential = verify.verify_edge_differential(
            builds[CANDIDATE], builds[RECOMPILED], run.ENV, source)
    require_file(compiler, compiler_sha)
    # Common base environment. Only the catalogue's env channel adds MATCHED_ARGS.
    env = dict(run.ENV)
    descriptors = {d["name"]: d for d in extras}
    channels = {d["name"]: d["channel"] for d in extras}
    for name, descriptor in descriptors.items():
        builds[name] = descriptor["tool" if descriptor["kind"] == INTERPRETER else "binary"]
    artifacts, launch_map = stage_builds(builds, descriptors, archive, work, out, records)
    launches, checked = verify_staged(launch_map, env, channels)
    require_staged_unchanged(launch_map, descriptors, artifacts, binaries, archive)
    if args.preflight_only:
        # Every selected suite is source/token/tool checked, staged at an
        # equal-length path and officially verified above. Stop here: no
        # meter/peak collection, sampler, CPU pinning, rows or timed report.
        print(f"preflight-only: checked={checked} launches={launches} entries={len(launch_map)}; "
              "no timed collection performed")
        preflight = dict(
            published=False, preflight_only=True, timed=False, edition=EDITION,
            archive_sha256=ARCHIVE_SHA, scoring=SCORING,
            revision=archive["revision"], upstream_files=verify.UPSTREAM,
            field_sources_sha256=verify.FIELD_SHA256, collector_env=run.ENV,
            protocol_sha256=digest(json.dumps(archive["protocol"], sort_keys=True).encode()),
            compiler_sha256=compiler_sha, compiler_banner=version.stdout.strip(),
            local_build_flags=["--release", "--strip", "--forbid-unsafe", "--no-cache"],
            observers={n: archive[n] for n in ("meter", "peak")},
            harness=harness, host=None, observe=False,
            allowed_cpus=sorted(allowed), launch_env=env, cpu=cpu, cpu_affinity_changed=False,
            machine=platform.platform(), finished=datetime.now(timezone.utc).isoformat(),
            python_version=platform.python_version(), tiktoken_version=tokenizer_version,
            tokenizer_cache=str(Path(os.environ["TIKTOKEN_CACHE_DIR"]).resolve()),
            tokenizer_sha256={name: sha for name, (_, sha) in TOKEN_FILES.items()},
            argv0_bytes=len(os.fsencode(launch_map[CANDIDATE][0])),
            env_bytes=sum(len(os.fsencode(k + "=" + v)) + 1 for k, v in env.items()),
            equal_length_argv0=True, encodings=tokens.ENCODINGS, tokens=records,
            field=list(launch_map), ranked_field=list(ranked_field(extra_names)),
            recompile=bool(args.recompile), artifacts=artifacts, run_directory=str(out),
            checked=dict(launches=launches, total_answers=checked, mismatches=0),
            differential=differential, measured=dict(rows=0, measured_answers=0))
        if extras:
            # Only present when --extra was used, mirroring the timed report.
            preflight["extras"] = describe_extras(extras)
        (out / "preflight.json").write_text(json.dumps(preflight, indent=2) + "\n")
        return
    start = datetime.now(timezone.utc).isoformat()
    log = out / "rows.jsonl"
    # Start the sampler before pinning the collector, so it can avoid the
    # measured CPU and its SMT siblings. Capture brackets only timed launches.
    with host_sampler(index, out, cpu, args.observe_ms) if args.observe else nullcontext() as observer:
        os.sched_setaffinity(0, {cpu})
        try:
            rows, measured = collect(launch_map, binaries, log, env, observer, extra_names, channels)
        finally:
            os.sched_setaffinity(0, allowed)
    finished = datetime.now(timezone.utc).isoformat()
    check_rows(rows, launch_map, extra_names)
    host = None
    if observer:
        from evaluation.observe.report import audit
        conditions = audit(observer.path)
        if (len(conditions["trials"]) != len(rows) or
                any(not t["completed"] or [t["case"], t["block"], t["group"]] != row[1:4]
                    for t, row in zip(conditions["trials"], rows))):
            verify.fail("host samples do not cover the measured schedule")
        host = {k: conditions[k] for k in ("samples", "risks", "gaps", "review", "trace_sha256")}
        if conditions["observer"]["interval_ms"] != observer.period:
            verify.fail("host sampler used an unexpected sampling interval")
        host.update(sha256=digest(observer.path.read_bytes()), sampler_sha256=SAMPLER_SHA,
                    interval_ms=observer.period)
    require_staged_unchanged(launch_map, descriptors, artifacts, binaries, archive)
    print(f"local subset: checked={checked} measured={measured} rows={len(rows)}")
    report = dict(
        published=False, edition=EDITION, archive_sha256=ARCHIVE_SHA, scoring=SCORING,
        revision=archive["revision"], upstream_files=verify.UPSTREAM,
        field_sources_sha256=verify.FIELD_SHA256, collector_env=run.ENV,
        protocol_sha256=digest(json.dumps(archive["protocol"], sort_keys=True).encode()),
        compiler_sha256=compiler_sha, compiler_banner=version.stdout.strip(),
        local_build_flags=["--release", "--strip", "--forbid-unsafe", "--no-cache"],
        observers={n: archive[n] for n in ("meter", "peak")},
        harness=harness, host=host, allowed_cpus=sorted(allowed), launch_env=env,
        cpu=cpu, nice=os.nice(0), machine=platform.platform(), started=start,
        model=next((s.partition(":")[2].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                    if s.startswith("model name")), None),
        finished=finished, artifacts=artifacts, run_directory=str(out),
        python_version=platform.python_version(), tiktoken_version=tokenizer_version,
        tokenizer_cache=str(Path(os.environ["TIKTOKEN_CACHE_DIR"]).resolve()),
        tokenizer_sha256={name: sha for name, (_, sha) in TOKEN_FILES.items()},
        argv0_bytes=len(os.fsencode(launch_map[CANDIDATE][0])),
        env_bytes=sum(len(os.fsencode(k + "=" + v)) + 1 for k, v in env.items()),
        encodings=tokens.ENCODINGS, tokens=records, columns=run.FIELDS,
        checked=dict(launches=launches, total_answers=checked, mismatches=0), differential=differential,
        measured=dict(rows=len(rows), measured_answers=measured),
        rows_sha256=digest(log.read_bytes()), **summarize(rows, records, extra_names))
    if extras:
        # Only present when --extra was used, so default reports are unchanged.
        report["extras"] = describe_extras(extras)
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
