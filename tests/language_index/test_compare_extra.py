"""Targeted tests for compare.py's optional ``--extra`` field widening.

Like ReplayTests in test_sweat.py, these never launch a suite binary or a
tool: classification hashes files, and schedule/scoring use synthetic rows.
Run from the Sweat repository root:

    python3 -B tests/language_index/test_compare_extra.py \\
      --index /path/to/language-index
"""
from __future__ import annotations

import argparse
import contextlib
import gzip
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import compare
from verify import digest, load_adapter, require_file

INDEX = None


def kit_bytes(member):
    with zipfile.ZipFile(INDEX / "kit/bench-linux.zip") as archive:
        return archive.read(member)


class ExtraArchive:
    """Load the pinned Edition 16 archive once for classification tests."""

    @classmethod
    def setUpClass(cls):
        path = INDEX / "data/runs/20261226T213004594206Z.json.gz"
        require_file(path, compare.ARCHIVE_SHA)
        with gzip.open(path) as stream:
            cls.archive = json.load(stream)


class ExtraNameTests(unittest.TestCase):
    def test_valid_names_pass_through_in_order(self):
        names = ("Alien", "Omega (CathedralOS)", "Bash/Shell", "C++", "Lua")
        self.assertEqual(compare.validate_extra_names(names), names)
        self.assertEqual(compare.validate_extra_names(()), ())
        self.assertEqual(compare.validate_extra_names(None), ())

    def test_duplicates_collisions_and_unsafe_names_refused(self):
        for names in (
            ("Alien", "Alien"),
            ("C",), ("Metal",), ("Sweat",),
            (compare.CANDIDATE,), (compare.RECOMPILED,),
            ("",), (" Alien",), ("Alien ",), ("-Alien",), ("../Alien",),
            ("Alien;rm",), ("Alien|sh",), ("Alien\nLua",), ("Alien\x00",),
            ("Alien\\Lua",), ("Alien/Lua/../../x",),
        ):
            with self.subTest(names=names), self.assertRaises(SystemExit):
                compare.validate_extra_names(names)

    def test_ranked_field_defaults_unchanged(self):
        self.assertEqual(compare.ranked_field(), compare.RANKED)
        self.assertEqual(compare.ranked_field(("Alien", "Lua")),
                         (*compare.RANKED, "Alien", "Lua"))


class ClassifyTests(ExtraArchive, unittest.TestCase):
    def test_measured_source_matches_all_archived_inputs(self):
        from evaluation.matched import ports
        for name, entry in self.archive["entries"].items():
            with self.subTest(name=name):
                compare.check_measured_source(name, ports.source(name), entry["sources"])

    def test_multifile_source_order_separator_and_manifest(self):
        from evaluation.matched import ports, toolchains
        for name in ("Truss", "Omega (CathedralOS)"):
            files = toolchains.files(name, compare.EDITION)
            archived = self.archive["entries"][name]["sources"]
            for text in ("".join(files.values()), "\n".join(reversed(files.values()))):
                with self.subTest(name=name), self.assertRaises(SystemExit):
                    compare.check_measured_source(name, text, archived)
        # Rust's measured text excludes the manifest; its hash is still mandatory.
        archived = dict(self.archive["entries"]["Rust"]["sources"])
        archived["Cargo.toml"] = digest(b"changed")
        with self.assertRaises(SystemExit):
            compare.check_measured_source("Rust", ports.source("Rust"), archived)

    def classify(self, names, files=None):
        with tempfile.TemporaryDirectory(prefix="extra-bin-") as directory:
            binaries = Path(directory)
            for filename, data in (files or {}).items():
                target = binaries / filename
                target.write_bytes(data)
                target.chmod(0o755)
            return compare.classify_extras(names, self.archive, binaries)

    def test_native_suite_from_kit_accepted(self):
        with tempfile.TemporaryDirectory(prefix="extra-bin-") as directory:
            binaries = Path(directory)
            (binaries / "Alien").write_bytes(kit_bytes("native/aln"))
            (descriptor,) = compare.classify_extras(["Alien"], self.archive, binaries)
            self.assertEqual(descriptor["kind"], compare.NATIVE)
            self.assertEqual(descriptor["run"], "./suite")
            self.assertEqual(digest(descriptor["binary"].read_bytes()),
                             self.archive["entries"]["Alien"]["artifact"])

    def test_native_multi_component_run_requires_matching_hash(self):
        # Rust runs ./target/release/suite in the archive; only the SHA gates it.
        with self.assertRaises(SystemExit):
            self.classify(["Rust"], {"Rust": b"not the archived suite"})

    def test_stripped_gig_and_trimpath_go_refused(self):
        # The kit deliberately ships byte-different Gig/Go builds; the strict
        # comparison must refuse them rather than relax the artifact check.
        for name, member in (("Gig", "native/gig"), ("Go", "native/go")):
            with self.subTest(name=name), self.assertRaises(SystemExit):
                self.classify([name], {name: kit_bytes(member)})

    def test_native_without_exact_binary_refused(self):
        for name in ("C++", "Objective-C", "Rattle", "Pascal", "Truss", "Sigil"):
            with self.subTest(name=name), self.assertRaises(SystemExit):
                self.classify([name])

    def test_interpreter_tool_pinned_in_bin_dir(self):
        # Keep the archived launch and source; supply an independently
        # pinned fixture in place of a system installation of GNU Awk.
        tool = b"test awk interpreter"
        entry = dict(self.archive["entries"]["AWK"], tool=digest(tool))
        with patch.object(self, "archive", {"entries": {"AWK": entry}}):
            (descriptor,) = self.classify(["AWK"], {"gawk": tool})
        self.assertEqual(descriptor["kind"], compare.INTERPRETER)
        self.assertEqual(descriptor["prefix"], ["-f", "Suite.awk", "--"])
        self.assertEqual(descriptor["artifact_file"], "Suite.awk")
        self.assertEqual(digest(descriptor["sources"]["Suite.awk"].encode()),
                         self.archive["entries"]["AWK"]["artifact"])
        self.assertEqual(descriptor["tool"].name, "gawk")

    def test_interpreter_pinned_tool_mismatch_refused(self):
        with self.assertRaises(SystemExit):
            self.classify(["JavaScript"], {"node": b"not the archived node"})

    def test_interpreter_from_path_when_tool_matches(self):
        tool = shutil.which("lua")
        if not tool:
            self.skipTest("lua not on PATH")
        entry = self.archive["entries"]["Lua"]
        if digest(Path(tool).read_bytes()) != entry["tool"]:
            self.skipTest("local lua tool SHA differs from Edition 16")
        (descriptor,) = self.classify(["Lua"])
        self.assertEqual(descriptor["kind"], compare.INTERPRETER)
        self.assertEqual(descriptor["prefix"], ["Suite.lua"])

    def test_missing_artifacts_and_unsupported_categories_refused(self):
        for name in ("C#", "Java", "Kotlin", "Scala", "Scheme", "AILANG",
                     "Idris", "VibeLang", "Tacit", "Goth", "NoSuchLanguage"):
            with self.subTest(name=name), self.assertRaises(SystemExit):
                self.classify([name])

    def test_compiled_payloads_with_system_launchers(self):
        from evaluation.matched import toolchains

        with tempfile.TemporaryDirectory(prefix="extra-compiled-") as directory:
            root = Path(directory)
            for name, launcher, artifact, prefix in (
                    ("VibeLang", "node", "suite.js", ["./suite.js"]),
                    ("Scheme", "guile", "suite.go",
                     ["--no-auto-compile", "-c", '(load-compiled "./suite.go")'])):
                tool = root / launcher
                tool.write_bytes(b"test launcher")
                tool.chmod(0o755)
                entry = dict(self.archive["entries"][name], tool=digest(tool.read_bytes()))
                archive = {"entries": {name: entry}}
                compiled = root / "artifacts" / name / artifact
                compiled.parent.mkdir(parents=True)
                compiled.write_bytes(b"test payload")
                with self.subTest(name=name), self.assertRaises(SystemExit):
                    compare.classify_extras([name], archive, root)
                entry["artifact"] = digest(compiled.read_bytes())
                descriptor, = compare.classify_extras([name], archive, root)
                self.assertEqual(descriptor["tool"], tool)
                self.assertEqual(descriptor["prefix"], prefix)
                self.assertEqual(descriptor["compiled"], compiled)
                if name == "Scheme":
                    for args in (prefix + ["extra"], ["-c", "(+ 1 1)"],
                                 [*prefix[:-1], '(load-compiled "../suite.go")']):
                        with self.assertRaisesRegex(SystemExit, "Guile launch"):
                            compare._interpreter(name, entry, None, [launcher, *args],
                                                 toolchains.files(name, compare.EDITION), root)
                out = root / name
                work = out / "work"
                work.mkdir(parents=True)
                staged, launches = compare.stage_builds(
                    {name: tool}, {name: descriptor}, archive, work, out, {name: {"sha256": "measured"}})
                self.assertEqual(launches[name][1:], prefix)
                self.assertEqual(staged[name]["artifact_sha256"], entry["artifact"])
                payload = launches[name][0].parent / artifact
                require_file(payload, entry["artifact"])
                payload.write_bytes(b"changed")
                with self.assertRaisesRegex(SystemExit, artifact):
                    compare.require_staged_unchanged(launches, {name: descriptor}, staged, root, archive)

    def test_native_origin_libraries_are_pinned_staged_and_rechecked(self):
        name = "Ultraviolet"
        with tempfile.TemporaryDirectory(prefix="extra-origin-") as directory:
            root = Path(directory)
            suite = root / name
            suite.write_bytes(b"native")
            entry = dict(self.archive["entries"][name], tool=digest(b"native"), artifact=digest(b"native"))
            archive = {"entries": {name: entry}}
            folder = root / "artifacts" / name
            folder.mkdir(parents=True)
            pins = {file: digest(file.encode()) for file in compare.ULTRAVIOLET_RUNTIME}
            for filename in pins:
                (folder / filename).write_bytes(filename.encode())
            with self.assertRaises(SystemExit):
                compare.classify_extras([name], archive, root)
            with patch.object(compare, "ULTRAVIOLET_RUNTIME", pins):
                descriptor, = compare.classify_extras([name], archive, root)
            out = root / "out"
            work = out / "work"
            work.mkdir(parents=True)
            staged, launches = compare.stage_builds(
                {name: suite}, {name: descriptor}, archive, work, out, {name: {"sha256": "measured"}})
            self.assertEqual(staged[name]["companions"], compare.describe_extras([descriptor])[0]["companions"])
            self.assertEqual(len(launches[name]), 1)
            for filename, sha in pins.items():
                library = launches[name][0].parent / filename
                require_file(library, sha)
                library.write_bytes(b"changed")
                with self.subTest(filename=filename), self.assertRaisesRegex(SystemExit, filename):
                    compare.require_staged_unchanged(launches, {name: descriptor}, staged, root, archive)
                library.write_bytes(filename.encode())

    def test_jvm_exact_argv_and_all_runtime_files(self):
        from evaluation.matched import toolchains

        with tempfile.TemporaryDirectory(prefix="extra-jvm-") as directory:
            root = Path(directory)
            java = root / "java"
            java.write_bytes(b"test JVM")
            java.chmod(0o755)
            for name, artifact in (("Java", "Suite.class"), ("Kotlin", "suite.jar"),
                                   ("Scala", "Suite$.class")):
                entry = dict(self.archive["entries"][name], tool=digest(java.read_bytes()))
                archive = {"entries": {name: entry}}
                folder = root / "artifacts" / name
                folder.mkdir(parents=True)
                (folder / artifact).write_bytes(b"test compiled payload")
                with self.subTest(name=name), self.assertRaises(SystemExit):
                    compare.classify_extras([name], archive, root)
                entry["artifact"] = digest((folder / artifact).read_bytes())
                if name == "Scala":
                    entry["library"] = digest(b"library")
                    (folder / "scala-library.jar").write_bytes(b"library")
                    (folder / "Suite.class").write_bytes(b"forwarder")
                    with self.assertRaisesRegex(SystemExit, "Suite.class"):
                        compare.classify_extras([name], archive, root)
                with patch.object(compare, "SCALA_FORWARDER_SHA", digest(b"forwarder")):
                    descriptor, = compare.classify_extras([name], archive, root)
                    self.assertEqual(descriptor["artifact_file"], artifact)
                    self.assertEqual(descriptor["prefix"], entry["run"].split()[1:])
                    self.assertEqual(descriptor["tool"], java)
                    for tokens in (["java", "-cp", "/tmp", "Suite"], ["java", "-jar", artifact, "x"]):
                        with self.assertRaisesRegex(SystemExit, "JVM launch"):
                            compare._interpreter(name, entry, None, tokens,
                                                 toolchains.files(name, compare.EDITION), root)
                    out = root / name
                    work = out / "work"
                    work.mkdir(parents=True)
                    staged, launches = compare.stage_builds(
                        {name: java}, {name: descriptor}, archive, work, out, {name: {"sha256": "measured"}})
                    self.assertEqual(launches[name][1:], descriptor["prefix"])
                    if name == "Scala":
                        companions = staged[name]["companions"]
                        self.assertEqual(companions["scala-library.jar"]["origin"], "archive.library")
                        self.assertEqual(companions["Suite.class"]["origin"], "scalac 3.10.1 rebuild")
                    for file in folder.iterdir():
                        path = launches[name][0].parent / file.name
                        self.assertEqual(path.read_bytes(), file.read_bytes())
                        path.write_bytes(b"different")
                        with self.subTest(name=name, path=file.name), self.assertRaises(SystemExit) as err:
                            compare.require_staged_unchanged(launches, {name: descriptor}, staged, root, archive)
                        self.assertIn(str(path), str(err.exception))
                        path.write_bytes(file.read_bytes())

    def test_catalogue_launchers_require_tool_and_compiled_artifact(self):
        from evaluation.matched import toolchains

        with tempfile.TemporaryDirectory(prefix="extra-tools-") as directory:
            root = Path(directory)
            # AILANG now requires a per-tool environment override. This
            # harness only supports the fixed collector environment.
            with self.assertRaisesRegex(SystemExit, "environment override"):
                compare.classify_extras(["AILANG"], self.archive, root)
            for name in ("Agentica", "Vera", "Lumen", "Hot", "Kujo", "Clank"):
                module = toolchains.CATALOGUE[name]
                entry = dict(self.archive["entries"][name])
                archive = {"entries": {name: entry}}
                tool = root / "tools" / name / module.TOOL
                tool.parent.mkdir(parents=True)
                tool.write_bytes(b"fake interpreter")
                tool.chmod(0o755)
                with self.subTest(name=name), self.assertRaises(SystemExit):
                    compare.classify_extras([name], archive, root)
                entry["tool"] = digest(tool.read_bytes())
                # The catalogue pin is an independent check, even if the archive matches.
                with self.subTest(name=name), self.assertRaises(SystemExit):
                    compare.classify_extras([name], archive, root)
                with patch.object(module, "DIGEST", entry["tool"]):
                    if module.ARTIFACT not in entry["sources"]:
                        compiled = root / "artifacts" / name / module.ARTIFACT
                        compiled.parent.mkdir(parents=True)
                        compiled.write_bytes(b"compiled")
                        with self.assertRaises(SystemExit):
                            compare.classify_extras([name], archive, root)
                        entry["artifact"] = digest(compiled.read_bytes())
                    d, = compare.classify_extras([name], archive, root)
                    self.assertEqual(d["prefix"], module.LAUNCH[1:])
                    self.assertEqual(d["channel"], getattr(module, "INPUT", "argv"))
                    self.assertEqual(d["tool"], tool)
                    out = root / name
                    work = out / "work"
                    work.mkdir(parents=True)
                    staged, launches = compare.stage_builds(
                        {name: tool}, {name: d}, archive, work, out, {name: {"sha256": "measured"}})
                    folder = launches[name][0].parent
                    self.assertEqual(launches[name][1:], d["prefix"])
                    self.assertEqual(staged[name]["artifact_sha256"], entry["artifact"])
                    for path, sha in entry["sources"].items():
                        require_file(folder / path, sha)
                    require_file(folder / module.ARTIFACT, entry["artifact"])
                    for path in {*entry["sources"], module.ARTIFACT}:
                        payload = folder / path
                        old = payload.read_bytes()
                        payload.write_bytes(b"changed")
                        with self.subTest(name=name, path=path), self.assertRaisesRegex(
                                SystemExit, "missing or mismatched file: .*" + path):
                            compare.require_staged_unchanged(launches, {name: d}, staged, root, archive)
                        payload.write_bytes(old)

    def test_invalid_staging_names_and_arguments_refused(self):
        from evaluation.matched import toolchains
        name = "Lumen"
        entry = self.archive["entries"][name]
        module = toolchains.CATALOGUE[name]
        files = toolchains.files(name, compare.EDITION)
        for bad in ("suite", "../outside", "", ".", "/abs", "two words", "a;touch"):
            with self.subTest(filename=bad), self.assertRaisesRegex(SystemExit, "staged filename"):
                compare._interpreter(name, entry, module, module.LAUNCH,
                                     {**files, bad: ""}, Path("."))
        for bad in ("../outside", "/tmp/x", "a|cat", "{tools}/x", "$(x)", "x\ny"):
            with self.subTest(token=bad), patch.object(module, "LAUNCH", [*module.LAUNCH, bad]):
                with self.assertRaisesRegex(SystemExit, "unsafe launcher argument"):
                    compare._interpreter(name, entry, module, module.LAUNCH, files, Path("."))
        for field, value in (("INPUT", "pipe"), ("RUN_ENV", {"A": "B"})):
            with patch.object(module, field, value, create=True), self.assertRaisesRegex(
                    SystemExit, "channel or environment"):
                self.classify([name])

    def test_native_input_channels(self):
        with tempfile.TemporaryDirectory(prefix="extra-stdin-") as directory:
            for name in ("LLMLang", "SEMAPRAX", "Tacit"):
                exe = Path(directory) / name
                exe.write_bytes(b"native suite")
                entry = dict(self.archive["entries"][name],
                             tool=digest(exe.read_bytes()), artifact=digest(exe.read_bytes()))
                d, = compare.classify_extras([name], {"entries": {name: entry}}, Path(directory))
                self.assertEqual((d["kind"], d["channel"]), (compare.NATIVE, "stdin"))


class LaunchTests(unittest.TestCase):
    def test_collector_and_resident_share_input_delivery(self):
        from evaluation.matched import run

        args, wanted, env = ["23", "", "abc", "é"], b"0\n3\n2\n", {"TEST": "1"}
        prefix = [Path("/work/00/suite"), "run", "a.src"]
        result = SimpleNamespace(stdout=wanted, stderr=b"\nKERN_TIME 5 10 0 3 1 0 2 0 0 0")
        for channel in ("argv", "stdin", "env"):
            with self.subTest(channel=channel), patch.object(subprocess, "run", return_value=result) as timed, \
                    patch.object(run, "resident", return_value=123) as resident:
                values = compare.measure(prefix, "meter", "peak", args, wanted, env,
                                         contextlib.nullcontext(), channel)
                self.assertEqual(values, [5, 4, 123, 2, 0, 0, digest(wanted)])
                command = [str(prefix[0]), *prefix[1:], *(args if channel == "argv" else [])]
                options = dict(cwd=prefix[0].parent, env={"TEST": "1"})
                text = "23\n\nabc\né\n"
                if channel == "stdin":
                    options["input"] = text.encode()
                else:
                    options["stdin"] = subprocess.DEVNULL
                if channel == "env":
                    options["env"]["MATCHED_ARGS"] = text
                timed.assert_called_once_with(["meter", *command], **options,
                                              capture_output=True, check=True, timeout=20)
                resident.assert_called_once_with("peak", command, wanted, **options)
                self.assertEqual(env, {"TEST": "1"})
        with self.assertRaises(SystemExit):
            compare.verify.launch_inputs(args, env, "pipe")


class ScheduleExtraTests(unittest.TestCase):
    def test_schedule_with_extra_and_row_checks(self):
        from evaluation.matched import run

        extras = ("Alien", "Omega (CathedralOS)", "C++", "Bash/Shell")
        references = {*compare.REFERENCES, *extras}
        field = (*compare.REFERENCES, compare.CANDIDATE, compare.RECOMPILED, *extras)
        trials = iter(compare.schedule(field, extras))
        rows = []
        previous = None
        for session, task, block, order, args, want in run.schedule(compare.EDITION):
            names = []
            for _ in field:
                key, actual_args, expected = next(trials)
                self.assertEqual((key[:3], actual_args, expected),
                                 ([session, task, block], args, want))
                names.append(key[3])
                rows.append([*key, 200000, 100, 40, 0, 0, 0, digest(want)])
            self.assertCountEqual(names, field)
            self.assertEqual([n for n in names if n in references],
                             [n for n in order if n in references])
            if block in (1, 3):
                self.assertEqual(names, previous[::-1])
            previous = names
        self.assertIsNone(next(trials, None))
        self.assertEqual(len(rows), 2 * 96 * len(field) * 5)
        compare.check_rows(rows, field, extras)

    def test_undeclared_extra_refused(self):
        field = (*compare.REFERENCES, compare.CANDIDATE, compare.RECOMPILED, "Alien")
        with self.assertRaises(SystemExit):
            next(iter(compare.schedule(field)))

    def test_missing_extra_refused(self):
        field = (*compare.REFERENCES, compare.CANDIDATE)
        with self.assertRaises(SystemExit):
            next(iter(compare.schedule(field, ("Alien",))))

    def test_duplicate_field_refused(self):
        field = (*compare.REFERENCES, compare.CANDIDATE, "Alien", "Alien")
        with self.assertRaises(SystemExit):
            next(iter(compare.schedule(field, ("Alien",))))


class SummarizeExtraTests(unittest.TestCase):
    def test_scoring_with_extra_keeps_controls_diagnostic(self):
        from evaluation.matched.cases import TASKS

        extras = ("Alien",)
        field = (*compare.REFERENCES, compare.CANDIDATE, compare.RECOMPILED, *extras)
        records, rows = {}, []
        for name in field:
            cost = 5 if name not in compare.ranked_field(extras) else 50 if name == compare.CANDIDATE else 100
            records[name] = dict(complete=[1000] * 3, tasks={t: [cost] * 3 for t in TASKS})
            for task in TASKS:
                for session in (1, 2):
                    for block in range(-1, 4):
                        value = 9999 if block == -1 else cost
                        rows.append([session, task, block, name, value * 1000, value, value])
        with contextlib.redirect_stdout(io.StringIO()):
            report = compare.summarize(rows, records, extras)
        ranked = compare.ranked_field(extras)
        self.assertEqual(report["ranked_field"], list(ranked))
        self.assertEqual(report["ranks"],
                         {n: 1 if n == compare.CANDIDATE else 2 for n in ranked})
        self.assertEqual(report["diagnostics"], ["Sweat", compare.RECOMPILED])
        self.assertEqual(report["index"]["overall"]["Alien"], [50.0] * 4)
        self.assertEqual(report["statistics"]["comparisons_to_C"], len(field) - 1)
        self.assertEqual(report["statistics"]["exploratory_pairs"],
                         len(field) * (len(field) - 1) // 2)
        margins = report["sensitivity"]["candidate_minus_reference_omit_one_family"]
        self.assertEqual(set(margins), set(ranked) - {compare.CANDIDATE})


class PreflightParserTests(unittest.TestCase):
    """Argument validation for --preflight-only; no suite is launched."""

    BASE = ("--index", "idx", "--archive", "a.gz", "--bin-dir", "bin",
            "--compiler", "sweat", "--out", "out")

    def parse(self, *extra):
        return compare.build_parser().parse_args([*self.BASE, *extra])

    def test_defaults_preserve_timed_mode(self):
        args = self.parse()
        self.assertFalse(args.preflight_only)
        self.assertFalse(args.observe)
        self.assertFalse(args.recompile)
        self.assertEqual(args.extra, [])
        self.assertIsNone(args.cpu)
        self.assertIsNone(args.observe_ms)

    def test_observer_period(self):
        default = compare.host_sampler(INDEX, Path("unused"), 5)
        self.assertEqual((default.period, default.exclude), (1000, [5]))
        for ms in (250, 3000, 60000):
            args = self.parse("--observe", "--observe-ms", str(ms))
            self.assertEqual(compare.host_sampler(INDEX, Path("unused"), 5, args.observe_ms).period, ms)
        for flags in (("--observe-ms", "1000"), ("--observe", "--observe-ms", "249"),
                      ("--observe", "--observe-ms", "60001"), ("--preflight-only", "--observe-ms", "600")):
            with patch.object(sys, "argv", [sys.argv[0], *self.BASE, *flags]), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
                compare.main()
            self.assertEqual(err.exception.code, 2)

    def test_preflight_and_recompile_flags_parse(self):
        self.assertTrue(self.parse("--preflight-only").preflight_only)
        args = self.parse("--preflight-only", "--recompile")
        self.assertTrue(args.preflight_only)
        self.assertTrue(args.recompile)

    def test_observe_conflicts_with_preflight_only(self):
        conflict = compare.preflight_conflict(True, True)
        self.assertIn("--observe cannot be combined with --preflight-only", conflict)
        for preflight_only, observe in ((True, False), (False, True), (False, False)):
            with self.subTest(preflight_only=preflight_only, observe=observe):
                self.assertIsNone(compare.preflight_conflict(preflight_only, observe))

    def test_main_rejects_observe_preflight_before_any_io(self):
        with tempfile.TemporaryDirectory(prefix="preflight-args-") as directory:
            out = Path(directory) / "out"
            argv = [sys.argv[0], "--index", str(Path(directory) / "index"),
                    "--archive", str(Path(directory) / "a.gz"),
                    "--bin-dir", str(Path(directory) / "bin"),
                    "--compiler", str(Path(directory) / "sweat"),
                    "--out", str(out), "--preflight-only", "--observe"]
            stderr = io.StringIO()
            with patch.object(sys, "argv", argv), contextlib.redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as caught:
                    compare.main()
            self.assertEqual(caught.exception.code, 2)
            self.assertIn("--observe cannot be combined with --preflight-only",
                          stderr.getvalue())
            self.assertFalse(out.exists())


class StageBuildsTests(unittest.TestCase):
    """Equal-length staging and official checks, with no timed collection."""

    def test_full_field_paths_are_equal_across_digit_boundaries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            work.mkdir()
            native = root / "sample"
            native.write_bytes(b"fixture")
            field = {f"test{i}": native for i in range(compare.MAX_FIELD)}
            records = {name: {"sha256": digest(b"source")} for name in field}
            _, launches = compare.stage_builds(field, {}, {"entries": {}}, work, root, records)
            self.assertEqual(len(launches), 105)
            self.assertEqual({len(os.fsencode(cmd[0])) for cmd in launches.values()},
                             {len(os.fsencode(work / "000/suite"))})

    def test_stage_and_verify_native_and_interpreter(self):
        source_text = 'puts "hi"\n'
        with tempfile.TemporaryDirectory(prefix="stage-") as directory:
            root = Path(directory)
            out = root / "out"
            work = out / "work"
            work.mkdir(parents=True)
            binaries = root / "bin"
            binaries.mkdir()
            native = binaries / "FakeNative"
            native.write_bytes(b"native suite")
            native.chmod(0o755)
            tool = binaries / "faketcl"
            tool.write_bytes(b"fake tool")
            tool.chmod(0o755)
            archive = {"entries": {
                "FakeNative": {"tool": digest(b"native suite")},
                "FakeInterp": {"tool": digest(b"fake tool"),
                               "sources": {"Suite.tcl": digest(source_text.encode())},
                               "artifact": digest(source_text.encode())},
            }}
            descriptor = dict(name="FakeInterp", kind=compare.INTERPRETER,
                              entry=archive["entries"]["FakeInterp"],
                              run="faketcl Suite.tcl", tool=tool,
                              prefix=["Suite.tcl"], artifact_file="Suite.tcl", compiled=None,
                              sources={"Suite.tcl": source_text}, channel="stdin")
            builds = {"FakeNative": native, "FakeInterp": tool}
            interpreters = {"FakeInterp": descriptor}
            records = {name: {"sha256": digest(name.encode())} for name in builds}
            artifacts, launch_map = compare.stage_builds(
                builds, interpreters, archive, work, out, records)
            argv0s = [str(launch[0]) for launch in launch_map.values()]
            cwds = [str(launch[0].parent) for launch in launch_map.values()]
            self.assertEqual(len({len(os.fsencode(p)) for p in argv0s}), 1)
            self.assertEqual(len({len(os.fsencode(p)) for p in cwds}), 1)
            self.assertEqual(artifacts["FakeNative"]["sha256"], digest(b"native suite"))
            self.assertEqual(launch_map["FakeNative"][0].read_bytes(), b"native suite")
            self.assertEqual(launch_map["FakeInterp"][1:], ["Suite.tcl"])
            staged = launch_map["FakeInterp"][0]
            self.assertTrue(staged.is_symlink())
            self.assertEqual(staged.resolve(), tool.resolve())
            self.assertEqual((staged.parent / "Suite.tcl").read_text(), source_text)

            calls = []

            def fake_official(binary, folder, env, *, tool_args=(), channel="argv"):
                calls.append((Path(binary), Path(folder), tuple(tool_args), channel))
                return 3, 30

            with patch.object(compare.verify, "verify_official",
                              side_effect=fake_official), \
                    patch.object(compare, "collect",
                                 side_effect=AssertionError("timed collection entered")) as collect:
                launches, checked = compare.verify_staged(launch_map, {"X": "1"}, {"FakeInterp": "stdin"})
            collect.assert_not_called()
            self.assertEqual((launches, checked), (6, 60))
            self.assertEqual([call[0] for call in calls],
                             [launch_map["FakeNative"][0], launch_map["FakeInterp"][0]])
            self.assertEqual([call[2] for call in calls], [(), ("Suite.tcl",)])
            self.assertEqual([call[3] for call in calls], ["argv", "stdin"])

    def test_stage_refuses_changed_executable(self):
        with tempfile.TemporaryDirectory(prefix="stage-") as directory:
            root = Path(directory)
            out = root / "out"
            work = out / "work"
            work.mkdir(parents=True)
            native = root / "FakeNative"
            native.write_bytes(b"not the archived suite")
            archive = {"entries": {"FakeNative": {"tool": digest(b"archived suite")}}}
            records = {"FakeNative": {"sha256": digest(b"source")}}
            with self.assertRaises(SystemExit):
                compare.stage_builds({"FakeNative": native}, {}, archive, work, out, records)


class PreflightMainTests(unittest.TestCase):
    """main(--preflight-only) with heavy steps mocked: checks, never times."""

    def setUp(self):
        if INDEX is None:
            self.skipTest("run via the --index harness (see module docstring)")

    def run_preflight(self, *flags, with_fake_extra=False):
        with tempfile.TemporaryDirectory(prefix="preflight-main-") as directory:
            root = Path(directory)
            index = root / "index"
            index.mkdir()
            binaries = root / "bin"
            binaries.mkdir()
            for name in (*compare.REFERENCES, "meter", "peak"):
                target = binaries / name
                target.write_bytes(f"binary-{name}".encode())
                target.chmod(0o755)
            compiler = root / "sweat"
            compiler.write_bytes(b"fake compiler")
            compiler.chmod(0o755)
            archive_path = root / "edition16.json.gz"
            archive = dict(revision="test-revision", protocol={}, env={},
                           meter="0" * 64, peak="1" * 64, entries={})
            with gzip.open(archive_path, "wt") as stream:
                json.dump(archive, stream)
            out = root / "out"
            extra_descriptor = None
            if with_fake_extra:
                tool = binaries / "faketcl"
                tool.write_bytes(b"fake tool")
                tool.chmod(0o755)
                source_text = 'puts "hi"\n'
                extra_descriptor = dict(
                    name="FakeInterp", kind=compare.INTERPRETER,
                    entry={"tool": digest(b"fake tool"),
                           "sources": {"Suite.tcl": digest(source_text.encode())},
                           "artifact": digest(source_text.encode())},
                    run="faketcl Suite.tcl", tool=tool, prefix=["Suite.tcl"],
                    artifact_file="Suite.tcl", sources={"Suite.tcl": source_text},
                    compiled=None, channel="env")
            records = {name: {"sha256": digest(name.encode()), "complete": [1, 1, 1],
                              "tasks": {}}
                       for name in (*compare.REFERENCES, compare.CANDIDATE)}
            if extra_descriptor is not None:
                records["FakeInterp"] = {"sha256": digest(b"fake source"),
                                         "complete": [1, 1, 1], "tasks": {}}
            official_calls = []

            def fake_official(binary, folder, env, *, tool_args=(), channel="argv"):
                self.assertEqual(channel, "env" if tool_args else "argv")
                official_calls.append((str(binary), tuple(tool_args)))
                return 2, 20

            def fake_build_new(adapter, compiler_arg, work, env):
                built = Path(work) / "new-suite"
                built.write_bytes(b"candidate suite")
                return built, Path(work) / "new"

            def fake_build_baseline(compiler_arg, work, env):
                built = Path(work) / "baseline-suite"
                built.write_bytes(b"baseline suite")
                return built, Path(work) / "baseline"

            def fake_harness(out_arg):
                (Path(out_arg) / "harness").mkdir(parents=True, exist_ok=True)
                return {}

            argv = [sys.argv[0], "--index", str(index), "--archive", str(archive_path),
                    "--bin-dir", str(binaries), "--compiler", str(compiler),
                    "--out", str(out), "--preflight-only", *flags]
            stdout = io.StringIO()
            with patch.dict(os.environ, {"TIKTOKEN_CACHE_DIR": str(root / "tiktoken")}), \
                    patch.object(sys, "argv", argv), \
                    patch.object(compare, "require_file"), \
                    patch.object(compare, "check_reference_files") as check_references, \
                    patch.object(compare, "classify_extras",
                                 return_value=(extra_descriptor,) if extra_descriptor else ()) as classify, \
                    patch.object(compare, "token_counts",
                                 return_value=(records, "0.14.0")) as token_counts, \
                    patch.object(compare, "archive_harness", side_effect=fake_harness), \
                    patch.object(compare.verify, "load_adapter", return_value=object()), \
                    patch.object(compare.verify, "verify_interface_and_source",
                                 return_value="candidate source"), \
                    patch.object(compare.verify, "run_checked",
                                 return_value=SimpleNamespace(stdout="sweat test\n")), \
                    patch.object(compare.verify, "build_new",
                                 side_effect=fake_build_new), \
                    patch.object(compare.verify, "build_baseline",
                                 side_effect=fake_build_baseline) as build_baseline, \
                    patch.object(compare.verify, "verify_edge_differential",
                                 return_value={"cases": 5675}) as edge_differential, \
                    patch.object(compare.verify, "verify_official",
                                 side_effect=fake_official), \
                    patch.object(compare, "collect",
                                 side_effect=AssertionError("timed collection entered")) as collect, \
                    patch.object(compare, "host_sampler",
                                 side_effect=AssertionError("host sampler entered")) as sampler, \
                    patch.object(compare, "check_rows",
                                 side_effect=AssertionError("row checks entered")) as check_rows, \
                    patch.object(compare, "summarize",
                                 side_effect=AssertionError("timed summary entered")) as summarize, \
                    patch("os.sched_setaffinity") as set_affinity, \
                    contextlib.redirect_stdout(stdout):
                compare.main()
            # Assertions run before the temp tree (and its outputs) vanish.
            self.assertTrue((out / "preflight.json").is_file())
            self.assertFalse((out / "report.json").exists())
            self.assertFalse((out / "rows.jsonl").exists())
            check_references.assert_called_once()
            classify.assert_called_once()
            token_counts.assert_called_once()
            collect.assert_not_called()
            sampler.assert_not_called()
            check_rows.assert_not_called()
            summarize.assert_not_called()
            set_affinity.assert_not_called()
            expected_field = [*compare.REFERENCES, compare.CANDIDATE]
            if "--recompile" in flags:
                expected_field.append(compare.RECOMPILED)
                build_baseline.assert_called_once()
                edge_differential.assert_called_once()
            else:
                build_baseline.assert_not_called()
                edge_differential.assert_not_called()
            if extra_descriptor is not None:
                expected_field.append("FakeInterp")
            self.assertEqual(len(official_calls), len(expected_field))
            self.assertEqual(len({len(os.fsencode(path)) for path, _ in official_calls}), 1)
            report = json.loads((out / "preflight.json").read_text())
            self.assertEqual(report["edition"], 16)
            self.assertEqual(report["launch_env"], report["collector_env"])
            self.assertEqual(report["field"], expected_field)
            return report, official_calls, stdout.getvalue()

    def test_preflight_checks_every_entry_without_timing(self):
        report, calls, output = self.run_preflight()
        self.assertTrue(report["preflight_only"])
        self.assertFalse(report["timed"])
        self.assertFalse(report["observe"])
        self.assertFalse(report["cpu_affinity_changed"])
        self.assertEqual(report["checked"],
                         {"launches": 2 * 7, "total_answers": 20 * 7, "mismatches": 0})
        self.assertEqual(report["measured"], {"rows": 0, "measured_answers": 0})
        self.assertFalse(report["recompile"])
        self.assertIsNone(report["differential"])
        self.assertNotIn("extras", report)
        self.assertTrue(report["equal_length_argv0"])
        self.assertEqual(len({len(os.fsencode(a["argv0"]))
                              for a in report["artifacts"].values()}), 1)
        self.assertEqual(len(calls), 7)
        self.assertIn("preflight-only:", output)
        self.assertNotIn("local subset:", output)

    def test_preflight_with_interpreter_extra_reports_and_checks_it(self):
        report, calls, _output = self.run_preflight(
            "--extra", "FakeInterp", with_fake_extra=True)
        self.assertEqual(report["field"][-1], "FakeInterp")
        self.assertEqual(report["ranked_field"][-1], "FakeInterp")
        (extra,) = report["extras"]
        self.assertEqual(extra["name"], "FakeInterp")
        self.assertEqual(extra["kind"], compare.INTERPRETER)
        self.assertEqual(extra["run"], "faketcl Suite.tcl")
        self.assertEqual(extra["channel"], "env")
        self.assertTrue(extra["tool"].endswith("faketcl"))
        self.assertEqual(extra["tool_sha256"], digest(b"fake tool"))
        self.assertEqual(extra["source_file"], "Suite.tcl")
        artifact = report["artifacts"]["FakeInterp"]
        self.assertEqual(artifact["kind"], compare.INTERPRETER)
        self.assertEqual(artifact["source_file"], "Suite.tcl")
        self.assertEqual(calls[-1][1], ("Suite.tcl",))
        self.assertEqual(len(calls), 8)

    def test_preflight_recompile_stages_and_checks_recompiled_entry(self):
        report, calls, _output = self.run_preflight("--recompile")
        self.assertTrue(report["recompile"])
        self.assertEqual(report["differential"], {"cases": 5675})
        self.assertIn(compare.RECOMPILED, report["field"])
        self.assertEqual(len(calls), 8)
        self.assertEqual(report["checked"]["launches"], 2 * 8)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", type=Path,
                        help="Language Index source root (or set LANGUAGE_INDEX)")
    options, rest = parser.parse_known_args()
    index = options.index or (
        Path(os.environ["LANGUAGE_INDEX"]) if os.environ.get("LANGUAGE_INDEX") else None)
    if index is None:
        parser.error("--index PATH is required (or set LANGUAGE_INDEX)")
    INDEX = index.resolve()
    load_adapter(INDEX)
    unittest.main(argv=[sys.argv[0], *rest], verbosity=2)
