"""Compare one pair of post-collection Core samples, plus both command pairs when supplied."""
import argparse,gzip,json,pathlib,sys
def summary(name):
    p=pathlib.Path(name)
    stream=gzip.open(p,'rt') if p.suffix=='.gz' else p.open()
    with stream:
        for line in stream:
            if not line.startswith('{'):continue
            row=json.loads(line)
            if 'result' in row and ('gc' in row['result'] or 'lists' in row['result']):return row['result']
            if 'measurement' in row:return row['measurement']
            if 'remainder' in row and 'heapUsed' in row:return row
    raise ValueError(f'no completed measurement in {p}')
def core(row):
    sample = row if 'remainder' in row else row['gc']
    return sample['remainder'], row.get('memory', row.get('counts', row))
p=argparse.ArgumentParser()
p.add_argument('small');p.add_argument('large');p.add_argument('--snapshot',nargs=2);p.add_argument('--verify',nargs=2)
p.add_argument('--population-from',nargs=2,help='matched H10 population counts for archived Stage 1')
a=p.parse_args()
rs,ms=core(summary(a.small));rl,ml=core(summary(a.large))
if a.population_from:
    ref=[core(summary(n))[1] for n in a.population_from]
    for actual,expected in zip([ms,ml],ref):assert actual['admissions']==expected['admissions']
    ms,ml=ref
calls=[ms['admissions'],ml['admissions']];assert calls[0]>0 and 3.8<=calls[1]/calls[0]<=4.2
delta=rl-rs
pop=[ms['residentPopulationBodyBytes'],ml['residentPopulationBodyBytes']]
limit=8*2**20+5*abs(pop[1]-pop[0])
out={'calls':calls,'coreRemainders':[rs,rl],'coreDelta':delta,'populationBytes':pop,'coreLimit':limit,'coreWithinLimit':abs(delta)<=limit}
ok=out['coreWithinLimit']
for cmd,files,cap in [('snapshot',a.snapshot,256),('verify',a.verify,320)]:
    if not files:continue
    rows=[summary(f) for f in files]
    for row,n in zip(rows,calls):assert row['command']==cmd and row['memory']['admissions']==n
    ns=[r['memory']['commandListEntries'] for r in rows]
    physical=[r['lists']['physicalEntries'] for r in rows]
    remainders=[r['lists']['remainder'] for r in rows]
    assert ns[1]>ns[0] and physical[1]>physical[0]
    increase=remainders[1]-remainders[0]-delta
    rate=increase/(ns[1]-ns[0]);passed=rate<=cap
    out[cmd]={'remainders':remainders,'furtherDelta':increase,'commandListEntries':ns,'physicalEntries':physical,
        'liveCollectionEntries':[r['lists']['liveCollectionEntries'] for r in rows],'bytesPerReportedEntry':rate,
        'bytesPerPhysicalEntry':increase/(physical[1]-physical[0]),'limit':cap,'withinLimit':passed}
    ok &= passed
print(json.dumps(out));sys.exit(0 if ok else 1)
