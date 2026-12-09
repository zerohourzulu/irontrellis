"""Compare the valid and contrast rotations from sealed run.py results."""
import hashlib
import json
from pathlib import Path
import sys

def load(path):
    data = (path/'result.json').read_bytes()
    manifest = dict(line.rstrip().split('  ',1)[::-1] for line in (path/'SHA256SUMS').read_text().splitlines())
    assert hashlib.sha256(data).hexdigest() == manifest['result.json'], str(path)
    result = json.loads(data)
    assert result['variant'] == 'valid'
    assert result['ordinaryVerdict'] == result['boundedVerdict']
    assert result['ordinaryVerdict']['status'] == 'accepted'
    return result

def compare(paths):
    small, large, old_small, old_large, walk = runs = [load(path) for path in paths]
    assert [r['fixture'] for r in runs] == ['F-gov-smoke','F-gov-300','F-gov-smoke','F-gov-300','F-gov-300']
    assert [r['control'] for r in runs] == ['none','none','foreign','foreign','walk']
    assert all(r['mode']=='full' for r in runs[:4])
    for actual, base in [(old_small,small),(old_large,large),(walk,large)]:
        assert actual['inputSha256']==base['inputSha256'] and actual['boundedVerdict']==base['boundedVerdict']
    def rot(run):
        row = run['rotation']
        assert row['type']=='OWNER_KEYS_ROTATED' and row['position']==run['events']-1
        return row
    small_r, large_r, old_s, old_l, walk_r = map(rot,runs)
    for row in [small_r,large_r]:
        assert row['rereads']<=64 and row['materialized']==[]
        assert row['hydratedKinds'].get('session',0)==0 and row['hydratedKinds'].get('counterparty',0)==0
    for row,n in [(old_s,3),(old_l,300)]:
        assert row['materialized'] and set(row['materialized'])=={n*(1+3)}, 'unchanged array must contain every credential'
    violations=[f for f in walk['findings'] if f['clause']=='per-event-rereads' and f['position']==walk_r['position']]
    assert len(violations)==1 and walk_r['rereads']>64
    pins=[r['eventPinnedBodyBytesPeak'] for r in [small_r,large_r,old_s,old_l]]
    facts={'positiveRotationPins':pins[:2], 'oldRotationPins':pins[2:],
           'oldArrayLengths':[old_s['materialized'],old_l['materialized']],
           'indexedRotationRereads':large_r['rereads'],'walkRotationRereads':walk_r['rereads'],
           'baselinePinBound':pins[1]<=pins[0],'literalOldPinGrowth':pins[3]>pins[2],
           'oldPopulationEnumerationDetected':True,'walkRejectedAtRotation':True}
    print(json.dumps(facts,indent=2))
    if not facts['baselinePinBound'] or not facts['literalOldPinGrowth']:
        return 1
    return 0

if __name__ == '__main__':
    if len(sys.argv)!=6:
        sys.exit('usage: compare.py SMALL LARGE FOREIGN_SMALL FOREIGN_LARGE WALK')
    sys.exit(compare([Path(p) for p in sys.argv[1:]]))
