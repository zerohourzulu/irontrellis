"""m20-python64 with both Python entry points, Reading B and signed inputs."""
import hashlib
import json
from pathlib import Path
import sys

repo, corpus, files = map(Path, sys.argv[1:])
sys.path.insert(0, str(repo / 'python/src'))
from irontrellis.store import StoreError, read_history, replay_history_bytes

doc = (repo/'python/README.md').read_bytes()
assert b'after it checks the trailing newline and the first-line byte limit' in doc
print(json.dumps(dict(python=sys.version, readingBDocSha256=hashlib.sha256(doc).hexdigest())), flush=True)

def observation(reader, file):
    try:
        if reader == 'path':
            stored = read_history(file)
        else:
            stored, result = replay_history_bytes(file.read_bytes())
            if result.status != 'ACCEPTED':
                return dict(status=result.status, code=result.code, position=result.position)
        return dict(accepted=True, portableHead=stored.record_hashes[-1])
    except StoreError as e:
        return dict(accepted=False, code=e.code, message=str(e))

failures = 0
for line in (corpus/'cases.jsonl').read_text().splitlines():
    row = json.loads(line)
    file = files/(row['id']+'.jsonl')
    with file.open('rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == row['sha256']
    for reader in ('path','replay'):
        got = observation(reader,file)
        kind, fmt, pos = row['kind'], row['format'], row['position']
        if kind == 'empty': ok = got.get('message') == 'empty history file'
        elif kind == 'cut': ok = got.get('message') == 'history file does not end with a newline'
        elif kind=='length-8388609' and pos==0: ok = got.get('code')=='LINE_TOO_LONG'
        elif fmt == 'format2':
            # Preserve exact outcomes for unrecognizable first lines as well.
            ok = got.get('code') == 'UNSUPPORTED_VERSION'
        elif kind == 'cap':
            ok = not got.get('accepted') and 'size limit' in got.get('message','')
        else: ok = got.get('portableHead') == row['baselineHead']
        print(json.dumps(dict(id=row['id'], reader=reader, sha256=row['sha256'], observed=got, meetsRow=ok)),flush=True)
        failures += int(not ok)
print(json.dumps(dict(failures=failures)))
sys.exit(int(failures>0))
