"""Take a signed 512-position prefix without keeping or regenerating signing keys."""
from pathlib import Path
from itertools import islice
import json
import hashlib
import sys
src,dest=map(Path,sys.argv[1:])
with (src/"history.jsonl").open("rb") as f:history=b"".join(islice(f,512))
with (src/"history.jsonl.anchors").open("rb") as f:rows=list(islice(f,512))
assert len(rows)==512
att=json.loads(rows[-1])["attestation"]
head=att["head"]
pin=json.loads((src/"history.jsonl.head").read_bytes())
pin.update(**head,recordHash=head["hash"],pinnedAt=head["canonicalTime"],attestation=att)
assert head["position"]==511 and json.loads(history.splitlines()[-1])["recordHash"]==head["hash"]
for name,anchors,positions in (("distinct",b"".join(rows),512),("repeat",rows[-1]*512,1)):
    d=dest/name
    d.mkdir(parents=True)
    m=dict(events=512,head=head,historySha256=hashlib.sha256(history).hexdigest(),
           anchorsSha256=hashlib.sha256(anchors).hexdigest(),expectedPositions=positions)
    (d/"history.jsonl").write_bytes(history)
    (d/"history.jsonl.anchors").write_bytes(anchors)
    (d/"history.jsonl.head").write_text(json.dumps(pin,separators=(",",":"))+"\n")
    (d/"manifest.json").write_text(json.dumps(m,indent=2)+"\n")
    print(json.dumps(m))
