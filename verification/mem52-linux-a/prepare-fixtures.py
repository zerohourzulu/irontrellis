"""Stage only public synthetic histories, bindings, record files and adapter probes."""
import argparse
import json
import shutil
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("mem52", type=Path)
p.add_argument("qualification", type=Path)
p.add_argument("target", type=Path)
a = p.parse_args()
f = a.mem52 / "AT-M02/vm-b/full/fixtures"
o = a.mem52 / "AT-M06/vm-b/full/fixtures/fixture-orphan"
for src in [f / name for name in ["fixture-packed135", "fixture-gen158", "fixture-per-call09",
                                    "fadapters-E5", "fadapters-E6", "fadapters-E8", "fadapters-E9"]] + [o]:
    case = src / "case"
    dest = a.target / src.name / "case"
    dest.mkdir(parents=True, mode=0o700)
    cfg = json.loads((case / "gateway.json").read_text())
    public = {key: cfg[key] for key in ["storageSlot", "storageId"] if key in cfg}
    public.update(historyFile="case/history.jsonl", storage="case/records")
    (dest / "gateway.json").write_text(json.dumps(public) + "\n")
    for path in [case/"history.jsonl", case/"history.jsonl.head", *case.glob("history.jsonl.attempt-storage-*.json")]:
        shutil.copy2(path, dest)
    for sub in ["records", "probes"]:
        if (case / sub).exists():
            shutil.copytree(case / sub, dest / sub)
a12 = a.target / "formats"
a12.mkdir(mode=0o700)
for name in ["migrated-format1-v2", "migrated-legacy-v2"]:
    for suffix in [".jsonl", ".jsonl.head"]:
        shutil.copy2(a.qualification / "m12-linux198/cases" / (name + suffix), a12)
