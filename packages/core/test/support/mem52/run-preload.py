"""Capture and compress the memory streams of an actual paged-all test driver and its children."""
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys

directory=Path(sys.argv[1]).resolve()
if not directory.is_dir() or list(directory.glob("memory-*.jsonl*")):
    raise ValueError("select a fresh receipt directory")
env=dict(os.environ,MEM52_TRACE_DIRECTORY=str(directory))
run=subprocess.run(sys.argv[2:],env=env)
totals=[]
for file in sorted(directory.glob("memory-*.jsonl")):
    last=None
    with file.open("rb") as src,gzip.open(str(file)+".gz","xb",compresslevel=1) as dest:
        for line in src:
            last=line
            dest.write(line)
    summary=json.loads(last) if last else {}
    if "commits" not in summary:raise ValueError(f"incomplete trace: {file.name}")
    file.unlink()
    totals.append({"trace":file.name+".gz",**summary})
print(json.dumps({"children":totals,"driverExit":run.returncode}))
if not totals:raise ValueError("no trace files")
sys.exit(run.returncode)
