"""Run one fresh child. Preserve both full streams and the operating system's wait4 peak."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

parser = argparse.ArgumentParser()
parser.add_argument("directory", type=Path)
parser.add_argument("--input", action="append", type=Path, default=[])
parser.add_argument("cmd", nargs=argparse.REMAINDER)
# Keep --input before the positional directory.
args = parser.parse_args()
cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
if not cmd:
    parser.error("missing command")
out = args.directory.resolve()
out.mkdir(parents=True, exist_ok=False)
tree = Path(__file__).resolve().parents[2]
def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()
def write(name, data):
    (out / name).write_text(json.dumps(data, indent=2) + "\n")

write("command.json", {"argv": cmd, "cwd": os.getcwd(), "platform": platform.platform(),
                       "commit": subprocess.check_output(["git", "-C", tree, "rev-parse", "HEAD"], text=True).strip(),
                       "environment": {key: os.environ[key] for key in ("TMPDIR", "NODE_OPTIONS", "MEM52_CORRECTNESS_ONLY", "IRONTRELLIS_REPLAY_PROGRESS") if key in os.environ},
                       "inputs": [{"path": str(p), "bytes": p.stat().st_size, "sha256": digest(p)} for p in args.input]})
start = time.monotonic()
with (out / "stdout.log").open("wb") as stdout, (out / "stderr.log").open("wb") as stderr:
    child = subprocess.Popen(cmd, stdout=stdout, stderr=stderr)
    if os.environ.get("MEM52_CORRECTNESS_ONLY") == "1":
        code = child.wait()
        metrics = {}
    else:
        _, status, usage = os.wait4(child.pid, 0)
        code = os.waitstatus_to_exitcode(status)
        child.returncode = code
        metrics = {"wallSeconds": time.monotonic()-start,
                   "wait4PeakRssBytes": usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)}
write("exit.json", {"exit": code, "pid": child.pid, **metrics})
(out / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in sorted(out.iterdir())))
subprocess.run(["shasum", "-a", "256", "--strict", "-c", "SHA256SUMS"], cwd=out, check=True)
sys.exit(code if code >= 0 else 128 - code)
