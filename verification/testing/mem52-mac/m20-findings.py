"""Audit the genesis-only result against the literal cross-reader comparison."""
import json,sys
from pathlib import Path
rows=[json.loads(s) for s in Path(sys.argv[1]).read_text().splitlines()]
mismatch=[]
for row in rows:
    if 'id' not in row:continue
    # Keep missing detail/reason and the actual scalar and message types intact.
    expected=row['ordinary']
    if expected.get('code')=='INVALID_HISTORY':
        same=row['genesis']==expected
        if not same:mismatch.append(row['id'])
        print(json.dumps(dict(id=row['id'],sameGenesisRefusal=same,actualGenesis=row['genesis'],
                              expectedCode=expected['code'],expectedMessage=expected['message'],
                              **({'expectedDetail':expected['detail']} if 'detail' in expected else {}))))
print(json.dumps(dict(genesisMismatchCount=len(mismatch),cases=mismatch)))
sys.exit(int(bool(mismatch)))
