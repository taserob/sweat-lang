"""Check shipped source boundaries and native tool outputs from the repo root."""
import csv
import json
from pathlib import Path
from statistics import median
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


def run(*cmd, status=0):
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=60)
    if proc.returncode != status:
        raise AssertionError((cmd, proc.returncode, proc.stderr[:1000]))
    return proc.stdout


class DeveloperTools(unittest.TestCase):
    def test_shipped_sources(self):
        # Check what is shipped. Source tarballs have no index.
        dirs = ("apps", "compiler", "examples", "packages", "tools")
        if (ROOT / ".git").exists():
            files = run("git", "ls-files", "-z", "--", *dirs)
            paths = (Path(raw.decode()) for raw in files.split(b"\0") if raw)
        else:
            paths = (p.relative_to(ROOT) for folder in dirs
                     for p in (ROOT / folder).rglob("*")
                     if not {".sweat", "__pycache__"}.intersection(p.parts)
                     and p.suffix not in {".so", ".o"})
        unexpected = []
        for path in paths:
            if not (ROOT / path).is_file():
                continue
            if path.suffix in {".swt", ".md", ".json", ".lock", ".scfg"}:
                continue
            # Sweat Web ships design system templates and preset themes in TOML alongside SCFG.
            if (path.parent in {Path("packages/sweat-web/templates"), Path("packages/sweat-web/themes")}
                    and path.suffix == ".toml"):
                text = (ROOT / path).read_text()
                self.assertTrue(text.strip(), path)
                continue
            # The Motion package ships GPU programs and an SDF texture.
            # Restrict their locations and check the runtime formats.
            if path.parent == Path("packages/sweat-motion/shaders") and path.suffix == ".comp":
                source = (ROOT / path).read_text()
                self.assertTrue(source.startswith("#version 450\n"), path)
                self.assertIn("void main()", source, path)
                continue
            if path == Path("packages/sweat-motion/shaders/mesh.glsl"):
                self.assertIn("vec4 renderModel(", (ROOT / path).read_text())
                continue
            if path == Path("packages/sweat-motion/shaders/adaptive.glsl"):
                self.assertIn("void resolvePixel(", (ROOT / path).read_text())
                continue
            if path == Path("packages/sweat-motion/shaders/composition.glsl"):
                self.assertIn("vec3 composite(", (ROOT / path).read_text())
                continue
            if path == Path("packages/sweat-motion/assets/tase_wordmark_sdf.png"):
                header = (ROOT / path).read_bytes()[:26]
                self.assertEqual(header[:8], b"\x89PNG\r\n\x1a\n")
                self.assertEqual(header[12:], b"IHDR\x00\x00\x04\x00\x00\x00\x02\x00\x08\x06")
                continue
            if path == Path("examples/sweat-motion/weave.obj"):
                lines = (ROOT / path).read_text().splitlines()
                self.assertEqual(sum(line.startswith("f ") for line in lines), 576)
                self.assertTrue(all(line.startswith(("#", "o ", "v ", "vt ", "vn ", "f ")) for line in lines))
                continue
            if path == Path("examples/sweat-motion/orbit.svg"):
                self.assertEqual(ET.parse(ROOT / path).getroot().tag, "{http://www.w3.org/2000/svg}svg")
                continue
            if path == Path("apps/spack/examples/Dockerfile"):
                # This is an input fixture for the spack example.
                recipe = (ROOT / path).read_text().splitlines()
                self.assertEqual([line for line in recipe if line.startswith("FROM ")],
                                 ["FROM scratch AS prepare", "FROM scratch"])
                self.assertEqual(recipe[-1], 'ENTRYPOINT ["/hello"]')
                continue
            if path == Path("examples/analytics/review.csv"):
                # This is the millisecond data behind the published chart.
                self.check_review_samples(ROOT / path)
                continue
            if path == Path("tools/build_awslc_static.py"):
                # Optional reproducible static AWS-LC archive builder script (pure Python stdlib).
                text = (ROOT / path).read_text()
                self.assertIn("BORINGSSL_PREFIX", text)
                self.assertIn("sweat_awslc", text)
                continue
            if path in {
                Path("tools/playground/.gitignore"),
                Path("tools/playground/build.py"),
                Path("tools/playground/index.html"),
            }:
                text = (ROOT / path).read_text()
                if path.name == "index.html":
                    self.assertIn("<!doctype html>", text.lower())
                    self.assertNotIn("<script src=", text.lower())
                    self.assertNotIn("https://", text.lower())
                continue
            unexpected.append(str(path))
        self.assertEqual(unexpected, [])

    def check_review_samples(self, path):
        report = json.loads(path.with_suffix(".json").read_text())
        samples = {}
        with path.open(newline="") as stream:
            rows = csv.reader(stream, strict=True)
            self.assertEqual(next(rows), ["category", "series", "value"])
            for category, series, value in rows:
                self.assertGreater(float(value), 0)
                samples.setdefault((category, series), []).append(float(value))
        self.assertEqual(set(samples), {(g["category"], g["series"]) for g in report["groups"]})
        for group in report["groups"]:
            category = group["category"]
            base = median(samples[category, "c71ea79"])
            values = samples[category, group["series"]]
            self.assertEqual(len(values), 9)
            self.assertEqual([round(100 * report["divisor"] * ms / base) for ms in values],
                             group["values"])

    def test_native_tools(self):
        for name in ("sweat-mcp", "gen-agent-dict", "sweat-audit", "gen-studio",
                     "swt_to_stdlib", "spirv-to-sweat", "gen-unicode", "gen-tables"):
            with self.subTest(tool=name):
                path = ROOT / "build" / name
                self.assertEqual(path.read_bytes()[:4], b"\x7fELF")
                headers = run("readelf", "-lW", path)
                self.assertNotIn(b"INTERP", headers)
                self.assertNotIn(b"RWE", headers)
                self.assertIn(b"GNU_STACK", headers)
        for source in ("tools/agent-dict", "tools/gen-studio", "tools/swt_to_stdlib.swt",
                       "tools/gen_unicode_tables.swt"):
            run("build/sweat-stage2", "test", source, "--human")

    def test_dictionary_mirror(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp)
            generate = ("build/gen-agent-dict", "--sync-website", site)
            run(*generate)
            run(*generate, "--check")
            data = run("build/gen-agent-dict", "--stdout")
            self.assertEqual(data, (ROOT / "docs/agent/dictionary.json").read_bytes())
            self.assertEqual(data, (site / "agent/dictionary.json").read_bytes())
            script = (site / "docs/data.js").read_text()
            payload = json.loads(script.split("window.SWEAT_DOCS = ", 1)[1].rstrip(";\n"))
            self.assertEqual(payload.pop("grammar"), (ROOT / "docs/grammar.lark").read_text())
            self.assertEqual(payload, json.loads(data))
            stale = site / ".well-known/mcp.json"
            stale.write_text("stale")
            run(*generate, "--check", status=1)
            self.assertEqual(stale.read_text(), "stale")
            run("build/gen-agent-dict", "--source", "std.missing", status=1)
            # SQLite's checksum-only dependency is a subset of std.compress.
            run("build/gen-agent-dict", "--source", "std.xxh64", status=1)
            codecs = run("build/gen-agent-dict", "--source", "std.compress")
            self.assertEqual(codecs.count(b"pub fn xxh64_raw("), 1)
            self.assertIn(b"pub fn zstd_compress(", codecs)

    def test_documented_workspace_matches_init(self):
        data = json.loads((ROOT / "docs/agent/dictionary.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "lab"
            run("build/sweat-stage2", "init", workspace, "--workspace")
            manifest = json.loads((workspace / "sweat.json").read_text())
            self.assertEqual(data["syntax"]["workspace_manifest_example"], manifest)

    def test_intrinsic_registration_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            types = Path(tmp) / "compiler/src/types.swt"
            types.parent.mkdir(parents=True)
            src = (ROOT / "compiler/src/types.swt").read_text()
            generate = ("build/gen-agent-dict", "--root", tmp, "--source", "std.rt")
            types.write_text(src)
            interface = run(*generate)
            self.assertIn(b"pub fn to_int[T](x: T) -> Int", interface)
            self.assertNotIn(b"envp_base", interface)
            for old, new in (
                ("INTR_LOAD_U8, false, true)", "INTR_LOAD_U8, false, false)"),
                ("INTR_LOAD_U8, false, true)", "INTR_LOAD_U8, false, dynamic)"),
                ("INTR_LOAD_U8, false, true)", "INTR_LOAD_U64, false, true)"),
                ("INTR_LOAD_U8, false, true)", "INTR_FUTURE, false, true)"),
                ("if intr_id == INTR_ENVP_BASE", "if intr_id == INTR_ENVP"),
                ("s_buf.vis = VIS_PUB", "s_buf.vis = VIS_PKG"),
                ("field_set(p, bfs + 1u32,", "field_set(p, bfs + 0u32,"),
            ):
                with self.subTest(new=new):
                    self.assertIn(old, src)
                    types.write_text(src.replace(old, new))
                    self.assertEqual(run(*generate, status=1), b"")

    def test_shader_fixtures(self):
        for flag, project in (("--triangle", "examples/vk-triangle"),
                              ("--ui", "packages/sweat-ui")):
            run("build/spirv-to-sweat", flag, project, "--from-spv", "--check")


if __name__ == "__main__":
    unittest.main()
