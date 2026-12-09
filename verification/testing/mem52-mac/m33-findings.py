"""Adjudicate saved CLI results, including the exact changed field paths."""
import json, sys
from pathlib import Path
data=[json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
runs={r['label']:r for r in data if 'exit' in r}
def compare(current,old,prefix=''):
    if type(current)!=type(old): return [prefix]
    if isinstance(current,dict):
        issues=[]
        for key in sorted(current.keys() | old.keys()):
            at=prefix+'.'+key if prefix else key
            if key not in current or key not in old: issues.append(at)
            else: issues.extend(compare(current[key],old[key],at))
        return issues
    return [] if current==old else [prefix]
misses=0
for fmt in ('legacy','format1','format2'):
    for cmd in ('snapshot','verify','inspect'):
        curr=json.loads(runs[fmt+'-h10-'+cmd]['stdout'])
        old=json.loads(runs[fmt+'-old-'+cmd]['stdout'])
        del curr['memory']
        diff=compare(curr,old)
        misses+=bool(diff)
        print(json.dumps(dict(format=fmt,command=cmd,changedPaths=diff)))
for cmd in ('snapshot','verify','inspect'):
    for n in (-1,2**53):
        key=cmd+'-'+str(n)
        cli=runs['range-cli-'+key];api=runs['range-api-'+key]
        detail=json.loads(cli['stderr']); obj=json.loads(api['stdout'])
        assert cli['exit']==2 and cli['stdout']=='' and detail['reason']=='READ_UNAVAILABLE'
        assert 'PROJECTION_UNSUPPORTED' in detail['detail'] and obj['detail']==dict(reason='PROJECTION_UNSUPPORTED',field='memory')
        named='memory' in cli['stderr']
        print(json.dumps(dict(command=cmd,count=n,apiNamesMemory=True,cliNamesMemory=named)))
        misses+=not named
print(json.dumps(dict(failedLiteralClauses=misses)))
sys.exit(int(bool(misses)))
