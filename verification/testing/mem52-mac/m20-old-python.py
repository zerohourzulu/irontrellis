"""Rebind the supported Python over-limit acceptance contrast to 04aa0cb."""
from pathlib import Path
import hashlib, json, sys
old, corpus, histories=map(Path,sys.argv[1:])
sys.path.insert(0,str(old/'python/src'))
from irontrellis.store import read_history,replay_history_bytes
for line in (corpus/'cases.jsonl').read_text().splitlines():
    case=json.loads(line)
    if case['format']=='format2' or case['kind']!='length-8388609':continue
    p=histories/(case['id']+'.jsonl')
    data=p.read_bytes()
    assert hashlib.sha256(data).hexdigest()==case['sha256']
    by_path=read_history(str(p))
    replayed,result=replay_history_bytes(data)
    assert result.status=='ACCEPTED'
    assert replayed.record_hashes==by_path.record_hashes and by_path.record_hashes[-1]==case['baselineHead']
    print(json.dumps(dict(id=case['id'],pathAccepted=True,replay=result.status,head=by_path.record_hashes[-1],sha256=case['sha256'])))
