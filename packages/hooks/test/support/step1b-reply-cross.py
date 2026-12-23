"""Offline reply and complete-line cross-check. Python checks the envelope, C the reply and counted streams."""
from pathlib import Path
from hashlib import sha256
from subprocess import run
import json, re, sys
if not __debug__: raise RuntimeError("Assertions must be enabled")
here = Path(__file__).resolve().parent
exe = str(Path(sys.argv[1]).resolve())
def load(name):
    return json.loads((here/("step1b-"+name+"-vectors.json")).read_text(encoding="utf-8"))
def codec(raw):
    outputs=[]
    for args in ([],["--stdout-bytes"],["--stderr-bytes"]):
        r=run([exe,*args],input=raw,capture_output=True,timeout=5)
        assert r.returncode in (0,1) and not r.stderr
        if r.returncode: assert not r.stdout, "reject without partial output"
        outputs.append(r.stdout if not r.returncode else None)
    if None in outputs:
        assert outputs==[None]*3
        return None
    canonical, stdout, stderr = outputs
    obj=json.loads(raw.decode("utf-8"))
    assert canonical==json.dumps(obj,ensure_ascii=False,separators=(",",":")).encode()
    assert (stdout,stderr)==(obj["stdout"].encode(),obj["stderr"].encode())
    return dict(canonicalHex=canonical.hex(),sha256=sha256(canonical).hexdigest(),
                stdoutHex=stdout.hex(),stderrHex=stderr.hex(),exitCode=obj["exitCode"])
KINDS=("replyTool","replyError")
def bound(kind,raw):
    # MR-539 addendum 17: the wire digest covers the formatter name with the canonical reply.
    return sha256(b'{"verdictKind":"'+kind.encode()+b'","reply":'+raw+b'}').hexdigest()
def verdict(line,expected_id):
    # Pin a complete byte sequence, including exactly one LF. This does not assert a live connection boundary.
    assert re.fullmatch("[a-f0-9]{32}",expected_id)
    lead=b'{"v":2,"kind":"verdict","id":"'+expected_id.encode()+b'","verdictKind":"'
    if not line.startswith(lead):return None
    kind=next((k for k in KINDS if line.startswith(lead+k.encode()+b'","reply":')),None)
    if kind is None:return None
    prefix=lead+kind.encode()+b'","reply":'
    suffix=re.search(rb',"writes":(true|false),"sha256":"([0-9a-f]{64})"}\n\Z',line)
    if not suffix:return None
    raw=line[len(prefix):suffix.start()]
    if not (0<len(raw)<=65536):return None
    result=codec(raw)
    # Addendum 19 M6: the reply on the line is its canonical spelling, byte for byte.
    if not result or bytes.fromhex(result["canonicalHex"])!=raw:return None
    result["sha256"]=bound(kind,raw)
    if suffix[2].decode()!=result["sha256"]:return None
    result.pop("canonicalHex")
    return dict(verdictKind=kind,writes=suffix[1]==b"true",**result)
original,wire,lines=map(load,["reply","wire","verdict"])
assert (len(original),len(wire),len(lines))==(9,125,34)
for cases in (original,wire,lines):
    assert len({r["label"] for r in cases})==len(cases)
for row in original:
    raw=bytes.fromhex(row["utf8Hex"])
    assert json.loads(raw)==row["reply"]
    result=codec(raw)
    assert result["canonicalHex"]==row["utf8Hex"] and result["sha256"]==row["sha256"]
    # The reply-bytes digest above pins the inner reply. The two wire digests are pinned beside it, one per kind.
    assert row["verdictSha256"]=={k:bound(k,raw) for k in KINDS},row["label"]
    assert len({row["sha256"],*row["verdictSha256"].values()})==3
for row in wire:
    if row["canonicalHex"] is None:
        assert row["reject"] in {"json","utf8","shape"},row["label"]
    else:
        assert "reject" not in row
    expected=None if row["canonicalHex"] is None else {k:v for k,v in row.items() if k not in ("label","wireHex")}
    assert codec(bytes.fromhex(row["wireHex"]))==expected,row["label"]
for row in lines:
    assert verdict(bytes.fromhex(row["lineHex"]),row["id"])==row["decoded"],row["label"]
assert {r["decoded"]["writes"] for r in lines if r["decoded"] is not None}=={True,False}
assert [r["decoded"]["verdictKind"] for r in lines if r["decoded"] is not None]==["replyTool"]*3+["replyError"]
assert [r["label"] for r in lines if r["decoded"] is None and r["label"].startswith(("kind-","two-stream-"))]==[
    "two-stream-encoding","kind-digest-of-other-kind","kind-reply-only-digest","kind-missing","kind-unknown"]
prefix,suffix=b'{"stdout":"',b'","stderr":"","exitCode":0}'
exact=prefix+b"a"*(65536-len(prefix+suffix)-1)+b"/"+suffix
assert len(exact)==65536 and codec(exact)["canonicalHex"]==exact.hex()
assert codec(exact.replace(b"/",b"aa")) is None
escaped=exact.replace(b"/",b"\\/")
assert len(escaped)==65537 and json.loads(escaped)==json.loads(exact) and codec(escaped) is None
short=load("compact")
assert len(short)==6 and {r["label"] for r in short}=={a+"-"+k for a in ("claude-code","codex","cursor") for k in ("blocking","tool")}
for row in short:
    reply=row["reply"]
    raw=json.dumps(reply,ensure_ascii=False,separators=(",",":")).encode()
    # The compact file pins the wire digest of each form under the formatter that makes it.
    kind=row["verdictKind"]
    assert kind=={"tool":"replyTool","blocking":"replyError"}[row["form"]],row["label"]
    assert row["sha256"]==bound(kind,raw) and row["sha256"]!=bound(KINDS[1-KINDS.index(kind)],raw),row["label"]
    assert codec(raw)==dict(canonicalHex=raw.hex(),sha256=sha256(raw).hexdigest(),
        stdoutHex=reply["stdout"].encode().hex(),stderrHex=reply["stderr"].encode().hex(),exitCode=reply["exitCode"]),row["label"]
    whole=b'{"v":2,"kind":"verdict","id":"'+b"0"*32+b'","verdictKind":"'+kind.encode()+b'","reply":'+raw+b',"writes":true,"sha256":"'+row["sha256"].encode()+b'"}\n'
    assert verdict(whole,"0"*32)["verdictKind"]==kind,row["label"]
    assert verdict(whole.replace(kind.encode(),KINDS[1-KINDS.index(kind)].encode(),1),"0"*32) is None,row["label"]
print("PASS: 9 original, 125 wire, 34 complete lines, 3 size cases, 6 compact forms. C checks objects and both streams. Python checks envelope, kind and bound digest.")
