"""Run the genuine old and H10 CLIs on identical legacy and format-1 cases with whole-read observers."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

node, old, current, fixtures = sys.argv[1:]
preload = Path(__file__).with_name("whole-reads.mjs").resolve().as_uri()
problems = []
with tempfile.TemporaryDirectory() as folder:
    work = Path(folder)
    storage = work / "records"
    storage.mkdir(mode=0o700)
    policy = work / "policy.json"
    policy.write_text('{"witnesses":[]}')
    policy.chmod(0o600)
    for name in ("migrated-legacy-v2", "migrated-format1-v2"):
        h = (Path(fixtures) / "formats" / (name + ".jsonl")).resolve()
        for tree in (old, current):
            dest = work / (name + "-" + Path(tree).name)
            selectors = ["--history", h, "--storage", storage]
            for verb, args in (("snapshot", [*selectors, "--directory", dest]), ("verify", ["--directory", dest]), ("inspect", selectors)):
                log = work / (dest.name + "-" + verb + ".json")
                cmd = list(map(str, [node, "--conditions=irontrellis-test", "--import", preload,
                                     Path(tree) / "packages/mcp-gateway/dist/ops-cli.js", verb, *args]))
                env = dict(os.environ, IRONTRELLIS_TEST_RUN="with-test-seams-v1", MEM52_TREE=tree, MEM52_HISTORY=str(h), MEM52_READ_TRACE=str(log), IRONTRELLIS_WITNESS_POLICY=str(policy))
                child = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
                trace = json.loads(log.read_text()) if log.is_file() else {}
                print(json.dumps(dict(case=name, tree=tree, argv=cmd, exit=child.returncode, stdout=child.stdout, stderr=child.stderr, trace=trace)), flush=True)
                if child.returncode or len(trace.get("loaded", [])) != 3 or len(trace.get("positive", [])) != 1:
                    problems.append([name, tree, verb, "observer or command failed"])
                if tree == current and trace.get("hits"):
                    problems.append([name, tree, verb, [h["api"] for h in trace["hits"]]])
print(json.dumps(dict(disagreements=problems)))
sys.exit(int(bool(problems)))
