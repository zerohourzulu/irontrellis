"""Re-encode 1,000 different M46 items in one exactly 64 MiB segment.

Only trailing JSON whitespace changes inside each .attempt.json member. Its parsed
value, including every identity/terms field and the canonical attempt digest, stays equal.
The source index, segment and item hashes are checked before any transformation.
"""
import base64
import hashlib
import json
from pathlib import Path
import sys

case, custody, dest = map(Path, sys.argv[1:])
def sha(b):
    return hashlib.sha256(b).hexdigest()
def canon(value):
    return json.dumps(value,ensure_ascii=False,separators=(",",":"),sort_keys=True).encode()
pins = dict((name,digest) for digest,name in (line.split("  ",1) for line in custody.read_text().splitlines() if "  " in line))
sources = {}
def verified(rel):
    b=(case/rel).read_bytes()
    assert sha(b)==pins["case/"+rel], rel
    sources[rel]=sha(b)
    return b
items=[]
ids=set()
header=None
for indexfile in sorted((case/"records/packed").glob("*.index.json")):
    rel=indexfile.relative_to(case).as_posix()
    index=json.loads(verified(rel))
    seg=verified(rel.replace(".index.json",".jsonl"))
    assert index["segmentSha256"]=="0x"+sha(seg)
    h=json.loads(seg.split(b"\n",1)[0])
    if header is None:
        header={**h,"seq":1,"created":1}
    assert all(h[k]==header[k] for k in ["storageId","historyId","version"])
    for entry in index["items"]:
        line=seg[entry["offset"]:entry["offset"]+entry["length"]]
        assert "0x"+sha(line)==entry["itemSha256"]
        item=json.loads(line)
        assert line==canon(item)+b"\n" and item["operationId"]==entry["operationId"]
        assert item["operationId"] not in ids
        ids.add(item["operationId"])
        items.append(item)
        if len(items)==1000: break
    if len(items)==1000: break
assert len(items)==1000
limit=64*1024*1024
used=len(canon(header))+1
rows=[]
# Account for every changed digit and every 4,096-character base64 fragment.
def content_len(n):
    chars=4*((n+2)//3)
    return chars+3*((chars+4095)//4096-1)+len(str(n))
for i,item in enumerate(items):
    member=next(f for f in item["files"] if f["name"].endswith(".attempt.json"))
    original=base64.b64decode("".join(member["content"]),validate=True)
    assert member["sha256"]=="0x"+sha(original) and len(original)==member["bytes"]
    base=len(canon(item))+1-content_len(len(original))
    budget=(limit-used)//(len(items)-i)
    lo,hi=len(original),131072
    while lo<hi:
        mid=(lo+hi+1)//2
        if base+content_len(mid)<=budget: lo=mid
        else: hi=mid-1
    padded=original.ljust(lo,b" ")
    assert json.loads(padded)==json.loads(original)
    text=base64.b64encode(padded).decode("ascii")
    member.update(bytes=lo,sha256="0x"+sha(padded),content=[text[j:j+4096] for j in range(0,len(text),4096)])
    row=canon(item)+b"\n"
    assert len(row)==base+content_len(lo)
    rows.append(row)
    used+=len(row)
# The segment header permits an integer timestamp. Use its decimal width to
# absorb the final base64 rounding remainder, without padding the canonical segment.
assert 0<=limit-used<=15
header["created"]=10**(limit-used)
prefix=canon(header)+b"\n"
segment=prefix+b"".join(rows)
assert len(segment)==limit
at=len(prefix); entries=[]
for i,(item,row) in enumerate(zip(items,rows),1):
    entries.append(dict(operationId=item["operationId"],line=i,offset=at,length=len(row),itemSha256="0x"+sha(row)))
    at+=len(row)
idx=canon(dict(version=index["version"],seq=1,historyId=header["historyId"],storageId=header["storageId"],segmentSha256="0x"+sha(segment),items=entries))
assert len(idx)<=256*1024
dest.mkdir(mode=0o700)
packed=dest/"packed"; packed.mkdir(mode=0o700)
files={"seg-00000001.index.json":idx,"seg-00000001.jsonl":segment}
for name,b in files.items():
    (packed/name).write_bytes(b);(packed/name).chmod(0o600)
history=verified("history.jsonl")
pin=verified("history.jsonl.head")
for name,b in {"history.jsonl":history,"history.jsonl.head":pin}.items():
    (dest/name).write_bytes(b);(dest/name).chmod(0o600)
cfg=json.loads(verified("gateway.json"))
m=dict(sourceDigests=sources,events=history.count(b"\n"),binding=dict(slot=cfg["storageSlot"],id=cfg["storageId"]),
       items=len(ids),head=json.loads(pin)["hash"],files={n:dict(bytes=len(b),sha256=sha(b)) for n,b in files.items()})
(dest/"manifest.json").write_text(json.dumps(m,indent=2)+"\n")
print(json.dumps({k:v for k,v in m.items() if k!="sourceDigests"}))
