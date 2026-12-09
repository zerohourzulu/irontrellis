"""Control for the 20,000-root run. Keep the same signed history, pin, and log-entry count."""
from pathlib import Path
import hashlib
import json
import shutil
import sys
src,out=map(Path,sys.argv[1:])
m=json.loads((src/"manifest.json").read_bytes())
rows=0
with (src/"history.jsonl.anchors").open("rb") as f:
    for last in f:
        rows+=1
assert rows==m["events"]==20000
assert json.loads(last)["attestation"]["head"]["position"]==m["head"]["position"]
out.mkdir(mode=0o700)
for name in ("history.jsonl","history.jsonl.head"):
    shutil.copyfile(src/name,out/name)
anchors=last*rows
(out/"history.jsonl.anchors").write_bytes(anchors)
m.update(anchorsSha256=hashlib.sha256(anchors).hexdigest(),anchorEntries=rows,distinctRootPositions=1)
(out/"manifest.json").write_text(json.dumps(m,indent=2)+"\n")
print(json.dumps(m))
