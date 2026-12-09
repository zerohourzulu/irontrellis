"""Create a public-fixture archive and verify its exact file set and content digests."""
import argparse
import hashlib
import json
from pathlib import Path
import tarfile

parser=argparse.ArgumentParser()
parser.add_argument("worker",type=Path)
parser.add_argument("row",choices=["M29","M52"])
args=parser.parse_args()
w=args.worker.resolve()
out=w/"out"/args.row
inputs={}
def include(root,folder,names):
    for name in names:
        source=root/name
        assert source.is_file() and not source.is_symlink()
        inputs[f"inputs/{folder}/{name}"]=source
if args.row=="M52":
    for folder in ("limits/companions","limits/companions-small","limits/line","roots","roots-updates","signed-pinned"):
        d=w/"scratch"/folder
        include(d,folder,["manifest.json","history.jsonl",*[name for name in ("history.jsonl.anchors","history.jsonl.head","history.jsonl.witness.json") if (d/name).exists()]])
    include(w/"inputs/F-edge","F-edge",["control.jsonl","session.jsonl","manifest.json"])
    include(w/"scratch/segment","segment",["history.jsonl","history.jsonl.head","manifest.json","packed/seg-00000001.index.json","packed/seg-00000001.jsonl"])
else:
    include(w/"scratch/anchors","derived-anchors",[p.name for p in (w/"scratch/anchors").iterdir() if p.name.startswith(("a-","b-","c-","d-","e-")) or p.name in ("manifest.json","v1-only")])
    for name in ("F-anchors-r2","F-anchors-10000-r2"):
        d=w.parent/"w1-fixtures/out"/name
        include(d,name,["manifest.json","history.jsonl","history.jsonl.head","scale.head",*[p.name for p in d.glob("*.anchors")]])
def sha(stream):
    h=hashlib.sha256()
    for chunk in iter(lambda:stream.read(2**20),b""):
        h.update(chunk)
    return h.hexdigest()
digests={}
archive=out/"public-inputs.tar.gz"
with tarfile.open(archive,"w:gz",compresslevel=3,format=tarfile.USTAR_FORMAT) as tar:
    for name,p in sorted(inputs.items()):
        info=tarfile.TarInfo(name)
        info.size=p.stat().st_size
        info.mode=0o600
        with p.open("rb") as stream:
            digests[name]=sha(stream)
            stream.seek(0)
            tar.addfile(info,stream)
with tarfile.open(archive,"r:gz") as tar:
    assert set(tar.getnames())==set(digests)
    for member in tar:
        assert member.isfile() and sha(tar.extractfile(member))==digests[member.name]
(out/"public-inputs.sha256").write_text("".join(f"{digest}  {name}\n" for name,digest in sorted(digests.items())))
print(json.dumps({"archive":str(archive),"bytes":archive.stat().st_size,"verifiedMembers":len(digests)}))
