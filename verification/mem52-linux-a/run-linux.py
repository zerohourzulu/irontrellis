"""Execute a verified export in the worker's private Linux directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

options = argparse.ArgumentParser()
options.add_argument("--node", type=Path, default=Path("bin/node"))
options.add_argument("--gate1-memory", action="store_true",
                     help="run just the coordinator-scheduled M34 heap measurements")
args = options.parse_args()
root = Path.cwd()
if platform.system() != "Linux":
    sys.exit("Linux required")
shared_root = Path.home() / "w-mem52-w4-linux-a"
if not any(root.is_relative_to(p) for p in (shared_root, Path("/root/w-w4-linux-a"))):
    sys.exit("Run from the worker's private directory")
if args.gate1_memory and platform.node().split(".")[0].lower() == "irontrellistest":
    sys.exit("Heap runs are reserved for gate1")

os.umask(0o077)
out = root / "out"
out.mkdir()
work = root / "work"
work.mkdir()
temp = work / "tmp"
temp.mkdir()
node = str(args.node.resolve())
runtime = json.loads(subprocess.check_output([node, "-p", "JSON.stringify([process.version,process.platform,process.arch])"]))
expected_arch = {"aarch64": "arm64", "x86_64": "x64"}[platform.machine()]
if runtime != ["v24.19.0", "linux", expected_arch]:
    sys.exit(f"Unexpected Node runtime: {runtime}")
driver = Path("repo/verification/mem52-linux-a")
harness = Path(__file__).resolve().parent
fixtures = Path("fixtures")
python = sys.executable
env = dict(os.environ, TMPDIR=str(temp), TMP=str(temp), TEMP=str(temp),
           MEM52_FIXTURES=str(fixtures.resolve()), PATH=str(Path(node).parent) + os.pathsep + os.environ["PATH"],
           PYTHONDONTWRITEBYTECODE="1", NODE_OPTIONS="")
seams = [node, "repo/scripts/with-test-seams.mjs"]
direct = [node, "--conditions=irontrellis-test"]
status = {}
binding = out / "execution.json"
def file_sha(path):
    with open(path, "rb") as f:
        sha = hashlib.sha256()
        for block in iter(lambda: f.read(1024 * 1024), b""):
            sha.update(block)
        return sha.hexdigest()

binding.write_text(json.dumps({
    "argv": sys.argv, "node": node, "runtime": runtime, "nodeSha256": file_sha(node),
    "payloadManifestSha256": file_sha("payload.sha256"),
    "harnessFiles": {name: file_sha(harness / name) for name in ("run-linux.py", "offline-oracle.py")},
    "mode": "gate1-memory" if args.gate1_memory else "correctness",
}, indent=2) + "\n")

def run(row, name, args, inputs=(), pair=False, extra=None):
    folder = out / row / ("linux-" + name)
    cmd = [python, driver / "receipt.py", folder, "--tree", "repo"]
    if pair:
        cmd.extend(["--tree", "old"])
    for item in (binding, *inputs):
        cmd.extend(["--input", item])
    child_env = env | (extra or {})
    if args[:len(direct)] == direct:
        child_env["IRONTRELLIS_TEST_RUN"] = "with-test-seams-v1"
    outcome = subprocess.run([*cmd, "--", *args], env=child_env)
    status[row + "/" + name] = outcome.returncode
    (out / "steps.json").write_text(json.dumps(status, indent=2) + "\n")
    print(row, name, outcome.returncode, flush=True)
    return outcome.returncode

def offline(row):
    flags = ["--measure-old-list"] if args.gate1_memory else []
    return run(row, "oracle", [python, harness / "offline-oracle.py", row, node, "old", "repo", fixtures, *flags],
               [fixtures], pair=True)

def live(row):
    run(row, "oracle", [node, driver / "live-oracle.mjs", row, "old", "repo"], pair=True)

core = Path("repo/packages/core/test")
gateway = Path("repo/packages/mcp-gateway/test")
if args.gate1_memory:
    offline("M34")
    results = []
    for mode in ("4097", "100000"):
        folder = out / "M34" / ("linux-" + mode)
        if run("M34", mode, [*direct, "--expose-gc", driver / "walk-measure.mjs", mode, folder]) == 0:
            results.append(folder / (mode + "-result.json"))
    if len(results) == 2:
        run("M34", "peak-comparison", [python, driver / "compare-peaks.py", *results], results)
    sys.exit(int(any(status.values())))

run("M63", "tenure", [*seams, "--test", core / "mem52-writer-tenure.test.mjs"])
target = out / "M63/linux-relay"
run("M63", "relay", [*seams, "--test", gateway / "relay-host-history-counter.test.mjs",
     gateway / "relay-host-history-boundary.test.mjs"],
    extra={"IRONTRELLIS_110G_STRICT_EVIDENCE_DIR": str(target / "strict"),
           "IRONTRELLIS_HOST_BOUNDARY_EVIDENCE_DIR": str(target / "boundary")})

run("M65", "rows", [*seams, driver / "rows.mjs", "M65", fixtures], [fixtures])
run("M65", "core", [*seams, "--test", core / "record-read-facts.test.mjs"])
run("M65", "projection", [*direct, driver / "projector-controls.mjs", fixtures],
    [fixtures, "repo/conformance/v2-human-attestation/vectors.json"])
run("M65", "adapters", [*direct, driver / "m02-adapter-verdicts.mjs", "repo", fixtures,
    out / "M65/linux-adapters", "plain"], [fixtures])
run("M05", "rows", [*seams, driver / "rows.mjs", "M05", fixtures], [fixtures])
run("M05", "census", [*seams, "--test", driver / "census.suite.mjs"], [fixtures])

live("M70")
offline("M12")
run("M12", "copy", [*direct, driver / "copy-trace.mjs", fixtures], [fixtures / "formats"])
run("M12", "inventory", [python, driver / "read-inventory.py", node, "old", "repo", fixtures],
    [fixtures / "formats"], pair=True)
offline("M30")
case = work / "case"
if run("M30", "generate", [*direct, driver / "generate-inspect.mjs", case]) == 0:
    run("M30", "capacity", [python, driver / "inspect-matrix.py", node, "old", "repo", case],
        [case / "records", *(case / name for name in ("history.jsonl", "history.jsonl.head", "open.jsonl", "open.jsonl.head"))],
        pair=True)
live("M28")
offline("M34")
run("M34", "defects", [node, driver / "walk-defects.mjs", "old", "repo", fixtures],
    [fixtures / "fixture-per-call09"], pair=True)
run("M34", "mutation", [*direct, driver / "walk-measure.mjs", "mutation", out / "M34/linux-mutation"])
sys.exit(int(any(status.values())))
