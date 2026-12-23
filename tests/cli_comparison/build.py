"""Build the six Blood tools and copy the seven commands from a signed Sweat SDK."""

from pathlib import Path
import argparse
import shutil
import subprocess as sp

parser = argparse.ArgumentParser()
parser.add_argument("--sdk", type=Path, required=True)
parser.add_argument("--blood", type=Path, required=True)
parser.add_argument("--source", type=Path, required=True)
options = parser.parse_args()
ref = options.source.resolve()
rev = "2d107f137191b2c89b36998034017627a48fbf34"


def git(*args):
    return sp.check_output(["git", *args], cwd=ref, text=True).strip()


if not __debug__:
    parser.error("Run with assertions enabled")
if git("rev-parse", "HEAD") != rev or git("status", "--porcelain", "--ignored"):
    raise SystemExit("Expected a clean Blood 0.0.19 source checkout")
if any(Path(item).exists() for item in ("apps","pkg","workspace.blood","bin")):
    parser.error("Run in a fresh benchmark directory")
sdk = options.sdk.resolve() / "bin"
blood = options.blood.resolve()
for compiler, pin in [(sdk / "sweat", "sweat 1.1.7 "), (blood, "blood 0.0.19 ")]:
    version = sp.check_output([compiler, "--version"], text=True)
    if not version.startswith(pin):
        raise SystemExit(version)
out = Path("bin").resolve()
out.mkdir()
for tool in "sgrep sjq sawk ssort swc ssed sb3sum".split():
    shutil.copy2(sdk / tool, out / tool)
tools = "bgrep bjq bawk2 bsort bwc bsed".split()
for name in ["pkg/regex", "pkg/walk", "pkg/verify", *("apps/" + t for t in tools)]:
    shutil.copytree(ref / name, name)
Path("workspace.blood").write_text('Workspace { members: ["pkg/**", "apps/*"] }\n')
for name in tools:
    sp.run([blood, "build", name + ".main", "--release", "-o", out / name], check=True)
