"""Run one worker check and seal its command, source revisions, inputs and entire output."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

p = argparse.ArgumentParser()
p.add_argument("folder", type=Path)
p.add_argument("--tree", type=Path, action="append", required=True)
p.add_argument("--input", type=Path, action="append", default=[])
args, cmd = p.parse_known_args()
if not cmd or cmd[0] != "--" or len(cmd) < 2:
    p.error("supply -- COMMAND")
cmd = cmd[1:]
d = args.folder.resolve()
d.mkdir(parents=True, exist_ok=False)

def digest(path):
    with path.open("rb") as fp:
        checksum = hashlib.sha256()
        for block in iter(lambda: fp.read(1024 * 1024), b""):
            checksum.update(block)
        return checksum.hexdigest()

def dump(name, obj):
    (d / name).write_text(json.dumps(obj, indent=2) + "\n")

trees = {}
for tree in args.tree:
    if (tree / ".git").exists():
        git = lambda *a: subprocess.check_output(["git", "-C", tree, *a], text=True).strip()
        trees[os.path.relpath(tree)] = {"commit": git("rev-parse", "HEAD"), "changes": git("status", "--short", "--untracked-files=no")}
    else:
        binding = json.loads((tree / "source-binding.json").read_text())
        for name, expected in binding["runtimeFiles"].items():
            if digest(tree / name) != expected:
                raise ValueError("export differs from sealed build: " + name)
        trees[os.path.relpath(tree)] = {"commit": binding["commit"], "sourceBindingSha256": digest(tree/"source-binding.json")}
def portable_arg(arg):
    if Path(arg).is_absolute():
        if Path(arg).is_relative_to(Path.cwd()):
            return os.path.relpath(arg)
        if arg == cmd[0]:
            return Path(arg).name
        raise ValueError("Use workspace-relative command arguments")
    return arg

dump("command.json", {"argv": [portable_arg(arg) for arg in cmd], "cwd": ".",
     "system": {"system": platform.system(), "release": platform.release(), "machine": platform.machine()},
     "trees": trees, "nodeOptions": os.getenv("NODE_OPTIONS")})
entries = {}
for src in args.input:
    files = sorted(src.rglob("*")) if src.is_dir() else [src]
    for f in files:
        if f.is_file():
            entries[os.path.relpath(f)] = digest(f)
dump("inputs.json", entries)
with (d / "output.log").open("wb") as out:
    try:
        status = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT).returncode
    except OSError as exc:
        out.write(str(exc).encode())
        status = 127
(d / "exit-status").write_text(str(status) + "\n")
files = sorted(f for f in d.rglob("*") if f.is_file())
(d / "SHA256SUMS").write_text("".join(digest(f) + "  " + str(f.relative_to(d)) + "\n" for f in files))
subprocess.run(["shasum", "-a", "256", "-c", "--strict", "SHA256SUMS"], cwd=d, check=True)
sys.exit(status)
