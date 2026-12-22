"""Exercise pin selection in an isolated installation prefix."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SWEAT = Path(os.environ.get("SWEAT_BIN", "build/sweat-stage2")).resolve()


class ProjectPin(unittest.TestCase):
    def test_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cwd = root / "project/src/sub"
            cwd.mkdir(parents=True)
            env = dict(os.environ, SWEAT_PREFIX=str(root), SWEAT_IGNORE_PIN="0")

            def run(*args, code=0):
                p = subprocess.run([SWEAT, *args], cwd=cwd, env=env, capture_output=True,
                                   text=True, timeout=5)
                self.assertEqual(p.returncode, code, p.stdout + p.stderr)
                return p.stdout + p.stderr

            version = run("--version")
            pin = root / "project/.sweat-version"
            pin.write_text(version.split()[1] + "\n")
            self.assertEqual(run("--version"), version)
            pin.write_text("nightly-1\n")
            self.assertIn("missing toolchain", run("--version", code=2))
            sdk = root / "installed tools/bin"
            sdk.mkdir(parents=True)
            registry = root / "share/sweat/toolchains"
            registry.mkdir(parents=True)
            (registry / "nightly-1").symlink_to(sdk)
            compiler = sdk / "sweat"
            compiler.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\nexit 7\n')
            compiler.chmod(0o755)
            self.assertEqual(run("check", "a b.swt", "--json", code=7), "check\na b.swt\n--json\n")
            shutil.copyfile(SWEAT, compiler)
            self.assertEqual(run("--version"), version)
            nearer = cwd / ".sweat-version"
            for bad in ("", "../bin", "/tmp/other", "nightly\nother", "a" * 65, "a\0b"):
                nearer.write_text(bad)
                self.assertIn("invalid toolchain", run("--version", code=2))
            nearer.unlink()
            for target in (pin, root / "missing"):
                nearer.symlink_to(target)
                self.assertIn("expected a regular file", run("--version", code=2))
                nearer.unlink()
            nearer.mkdir()
            env["SWEAT_IGNORE_PIN_OTHER"] = "1"
            for setting in ("", "0", "10", "1=2"):
                env["SWEAT_IGNORE_PIN"] = setting
                self.assertIn("expected a regular file", run("--version", code=2))
            env["SWEAT_IGNORE_PIN"] = "1"
            self.assertEqual(run("--version"), version)


if __name__ == "__main__":
    unittest.main()
