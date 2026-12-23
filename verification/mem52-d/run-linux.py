"""Run one requested section in the worker directory on the assigned VM.

Usage: python3 TREE/verification/mem52-d/run-linux.py M52-core|M52-companions|M52-lists|M52-segment|M64-small|M64-10000
TREE is the built checkout with these drivers and the package-C observer. Public fixtures are under inputs/.
Optionally supply a valid large-body history in inputs/body/ with a manifest holding the oracle head and root.
Use a new run tag for retries. Every child captures both streams separately.
"""
import json
import os
import platform
import shutil
import sys
from pathlib import Path
import subprocess

os.umask(0o077)
section = sys.argv[1]
assert platform.system() == "Linux"
section_names = {"M52-core", "M52-companions", "M52-lists", "M52-segment", "M64-small", "M64-10000"}
assert section in section_names
correctness_only=os.environ.get("MEM52_CORRECTNESS_ONLY")=="1"
if correctness_only:
    allowed=sorted(os.sched_getaffinity(0))[:2]
    os.sched_setaffinity(0,allowed)
else:
    os.environ.setdefault("IRONTRELLIS_REPLAY_PROGRESS","1")
base = Path.cwd().resolve()
suite = Path(__file__).resolve().parent
tree = suite.parents[1]
source = base / "inputs"
tag = os.environ.get("MEM52_RUN_TAG", "linux-01")
work = base / "jobs" / tag / section
work.mkdir(parents=True, exist_ok=False)
temp = work / "tmp"
temp.mkdir(mode=0o700)
os.environ["TMPDIR"] = str(temp)
node = shutil.which("node")
assert node
node_args = [node, "--conditions=irontrellis-test", "--expose-gc"]
row = base / "out" / section.split("-")[0] / tag / section
row.mkdir(parents=True, exist_ok=False)
recorder = suite / "record.py"
outcomes = {}
def run(name, inputs, argv, expected_failure=None):
    arguments = []
    for p in inputs:
        arguments.extend(["--input", str(p)])
    receipt = row / name
    child_env = os.environ.copy()
    if argv[:len(node_args)] == node_args:
        child_env["IRONTRELLIS_TEST_RUN"] = "with-test-seams-v1"
    code = subprocess.run([sys.executable, recorder, *arguments, receipt, "--", *map(str, argv)], env=child_env).returncode
    if expected_failure:
        outcomes[name] = "EXPECTED_RED" if code == 1 and expected_failure in (receipt/"stderr.log").read_text() else "UNEXPECTED"
    else:
        outcomes[name] = "OK" if code == 0 else "FAILED"
    return code
def fixture(folder):
    return [p for p in sorted(folder.iterdir()) if p.is_file() and p.name.startswith(("manifest.json","history.jsonl"))]
def js(name, file, args, ins, expected=None):
    return run(name,ins,[*node_args,suite/file,*args],expected)
def classify_body_defect(name, structural=False):
    receipt=row/name
    if outcomes.get(name)!="FAILED" or json.loads((receipt/"exit.json").read_text())["exit"]!=1:
        return
    stderr=(receipt/"stderr.log").read_text()
    if structural:
        marker="FIX-MEMCAPS-01: full canonical text"
    else:
        marker="staging exceeds three times the largest body"
    if marker not in stderr:
        return
    details=json.loads((receipt/"stdout.log").read_text())
    if structural:
        matches=details["fullTextAndEnvelopedPayload"] and details["diskOnly"] and details["envelopeBytes"]==14 and details["bodyBytes"]==2**21
    else:
        matches=details["target"]==2**21 and details["peaks"]["staging"]==3*details["target"]+14 and details["peaks"]["bodiesInMemory"]==0
    if matches:
        outcomes[name]="KNOWN_DEFECT_FIX-MEMCAPS-01"
if section == "M52-core":
    root_case=os.environ.get("MEM52_ROOTS_FIXTURE","roots")
    assert root_case in ("roots","roots-updates")
    if correctness_only:
        js("body-component-overlap","m52-body-overlap.mjs",[],[suite/"m52-body-overlap.mjs",suite/"body-fixture.mjs"])
        classify_body_defect("body-component-overlap",structural=True)
        anchors=source/"limits/companions"
        js("whole-anchor","m52-anchor-bytes.mjs",["companions",anchors],fixture(anchors),"the anchor parser received a full-file copy")
        repeated=work/"roots-repeat"
        if run("generate-roots-repeat",fixture(source/root_case),[sys.executable,suite/"make-repeated-roots.py",source/root_case,repeated])==0:
            js("roots-repeat","m52-functional.mjs",["roots-repeat",repeated],fixture(repeated))
        for case,folder in [("line","limits/line"),("reserve","F-edge"),("pool","signed-pinned"),("companions","limits/companions"),("body","body"),("roots",root_case)]:
            d=source/folder
            if not d.exists():
                outcomes[case]="MISSING_HISTORY"
                continue
            files=fixture(d)
            if case=="reserve":files.extend(d.glob("*.jsonl"))
            js(case,"m52-functional.mjs",[case,d],files)
            if case=="pool":
                js("old-pool","m52-old-pool.mjs",[base/"old",d],files,"unfinished signature batches exceed eight")
        print(json.dumps(outcomes,indent=2))
        sys.exit(0 if all(v in ("OK","EXPECTED_RED") for v in outcomes.values()) else 1)
    repeated=work/"roots-repeat"
    run("generate-roots-repeat",fixture(source/root_case),[sys.executable,suite/"make-repeated-roots.py",source/root_case,repeated])
    for case,folder,baseline in [
        ("companions-small","limits/companions-small",None),("companions","limits/companions","companions-small"),
        ("roots-base",root_case,None),("roots-repeat","roots-repeat",None),("line","limits/line",None),
        ("reserve","F-edge",None),("pool","signed-pinned",None)]:
        d=repeated if case=="roots-repeat" else source/folder
        files=fixture(d)
        if case=="reserve":files+=list(d.glob("*.jsonl"))
        args=[case,d]
        if baseline:
            prior=row/baseline/"stdout.log"
            args.append(prior)
            files.append(prior)
        js(case,"m52-core.mjs",args,files)
    d=source/"limits/companions"
    js("whole-anchor","m52-anchor-bytes.mjs",["companions",d,row/"companions-small/stdout.log"],fixture(d),"memory.buffers<=30*MiB")
    d=source/"signed-pinned"
    js("old-pool","m52-old-pool.mjs",[base/"old",d],fixture(d),"unfinished signature batches exceed eight")
    js("body-component","m52-body-store.mjs",[],[suite/"m52-body-store.mjs",suite/"body-fixture.mjs"])
    classify_body_defect("body-component")
    d=source/"body"
    if d.exists():js("body-history","m52-body-history.mjs",["body",d],fixture(d))
    else:outcomes["body-history"]="MISSING_HISTORY"
    d=source/root_case
    prior=row/"roots-repeat/stdout.log"
    js("roots","m52-core.mjs",["roots",d,prior],[*fixture(d),prior])
elif section == "M52-companions":
    storage=work/"records"
    storage.mkdir(mode=0o700)
    for size in ("companions-small","companions"):
        d=source/"limits"/size
        snap=work/(size+"-snapshot")
        for operation in ("inspect","snapshot","verify"):
            if operation=="verify" and not (snap/"snapshot.jsonl").exists():
                outcomes[size+"-verify"]="SNAPSHOT_UNAVAILABLE"
                continue
            args=[operation,d,storage,snap];files=fixture(d)
            if size=="companions":
                prior=row/("companions-small-"+operation)/"stdout.log"
                args.append(prior);files.append(prior)
            if operation=="verify":files.append(snap/"snapshot.jsonl")
            if correctness_only:
                js(size+"-"+operation,"m52-functional.mjs",[operation,d,snap,storage],files)
            else:
                js(size+"-"+operation,"m52-command.mjs",args,files)
elif section == "M52-lists":
    segment=source/"segment";d=work/"case";snap=work/"snapshot"
    if run("generate",[segment/"manifest.json",segment/"packed/seg-00000001.index.json"],[sys.executable,suite/"make-lists.py",segment,d])==0:
        file="m52-functional.mjs" if correctness_only else "m52-lists.mjs"
        storage=[d/"records"] if correctness_only else []
        js("snapshot",file,["snapshot",d,snap,*storage],fixture(d))
        if (snap/"snapshot.jsonl").exists():
            js("verify",file,["verify",d,snap,*storage],[*fixture(d),snap/"snapshot.jsonl"])
        else:outcomes["verify"]="SNAPSHOT_UNAVAILABLE"
elif section == "M52-segment":
    d=source/"segment"
    for mode in ("single","join"):
        js(mode,"m52-segment.mjs",[d,mode],[*fixture(d),*sorted((d/"packed").iterdir())],
           "packed reader retained chunks while assembling its full buffer" if mode=="join" else None)
elif section == "M64-small":
    d=work/"case";snap=work/"snapshot"
    if js("generate","make-f-packed.mjs",[d],[suite/"make-f-packed.mjs"])==0:
        files=[d/"history.jsonl",d/"history.jsonl.head",d/"gateway.json",d/"fixture-result.json"]
        cfg=json.loads((d/"gateway.json").read_text())
        for mode in (("atomic","scope") if correctness_only else ("ownership","atomic","scope","strong")):
            js(mode,"m64-batches.mjs",[d,mode],files,{"scope":"foreign, copied and constructed batches must be refused","strong":"all 1000 finished batches must clear"}.get(mode))
        ok=run("snapshot",files,[*node_args,tree/"packages/mcp-gateway/dist/ops-cli.js","snapshot","--config",d/"gateway.json",
                                 "--history",d/"history.jsonl","--storage",cfg["storage"],"--directory",snap])
        if ok==0:
            for mode in ("substitution","scope-contrast"):
                js(mode,"m64-operator.mjs",[d,snap,mode,"6"],[*files,snap/"snapshot.jsonl"])
        else:outcomes["operator"]="SNAPSHOT_UNAVAILABLE"
    run("relay",[suite/"m64-relay.suite.mjs"],[*node_args,"--test",suite/"m64-relay.suite.mjs"])
else:
    d=work/"packed10000"
    existing=os.environ.get("MEM52_PACKED_SNAPSHOT")
    snap=Path(existing).resolve() if existing else d/"snaps/packed"
    if existing:
        assert snap.is_relative_to(base), "use the snapshot inside this worker's folder"
        ok=0
    else:
        ok=js("generate","generate-packed.mjs",[tree,d,"10000",os.environ.get("MEM52_PACK_MINUTES","1440")],[suite/"generate-packed.mjs"])
    if ok==0:
        indexes=sorted((snap/"records/packed").glob("*.index.json"))
        ids=[item["operationId"] for index in indexes for item in json.loads(index.read_bytes())["items"]]
        assert len(ids)==len(set(ids))==10000
        inputs=[snap/"history.jsonl",snap/"history.jsonl.head",snap/"snapshot.jsonl",*indexes]
        # Reachability checks the count of live batches without collecting timing or heap sizes.
        js("reachability","m64-operator.mjs",[snap,snap,"reachability","10000"],inputs)
    else:outcomes["reachability"]="FIXTURE_UNAVAILABLE"
print(json.dumps(outcomes,indent=2))
sys.exit(0 if all(v in ("OK","EXPECTED_RED") for v in outcomes.values()) else 1)
