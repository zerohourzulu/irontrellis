"""Fresh-process M33 Mac checks, from m33-current225 and m33-mac34."""
import json, os, shutil, subprocess, sys, tempfile
from pathlib import Path
node, tree, old, corpus, work = map(lambda x:Path(x).resolve(),sys.argv[1:])
work.mkdir(mode=0o700,parents=True,exist_ok=False)
here=Path(__file__).resolve().parent
policy=work/'witness-policy.json';policy.write_text('{"witnesses":[]}\n');policy.chmod(0o600)
env=dict(os.environ, IRONTRELLIS_WITNESS_POLICY=str(policy))
for key in ('NODE_OPTIONS','NODE_PATH'): env.pop(key,None)
ordinary=set('version mode events admissions historyBytes maxRss'.split())
bounded=ordinary|set('stateRecords migratedPrefixEvents indexEntries plannedPositions largestBody tables bodiesInMemory buffers staging commandTables eventCacheLineBytes hydratedBodyBytes pinnedBodyBytesPeak residentPopulationBodyBytes commandListEntries workFileLiveBytes workFileAppendedBytes workFileLength workFileCompactions deterministicBound'.split())
newcli=tree/'packages/mcp-gateway/dist/ops-cli.js'
oldcli=old/'packages/mcp-gateway/dist/ops-cli.js'
mismatches=[]
def run(label,args,extra=None):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        argv=list(map(str,[node,*args]))
        child=subprocess.Popen(argv,env={**env,**(extra or {})},stdout=out,stderr=err)
        _,status,usage=os.wait4(child.pid,0);child.returncode=os.waitstatus_to_exitcode(status)
        out.seek(0);err.seek(0);stdout=out.read().decode();stderr=err.read().decode()
    w=int(usage.ru_maxrss)*(1 if sys.platform=='darwin' else 1024)
    print(json.dumps(dict(label=label,argv=argv,extra=extra,exit=child.returncode,W=w,stdout=stdout,stderr=stderr)),flush=True)
    return child.returncode,stdout,stderr,w
def check(name,condition):
    if not condition:mismatches.append(name)
flags=['--max-semi-space-size=8','--heap-growing-percent=30']
for fmt in ('legacy','format1','format2'):
    src=work/fmt;shutil.copytree(corpus/'seeds'/fmt,src)
    hist,storage=src/'history.jsonl',src/'records'
    directory=work/(fmt+'-snapshot')
    results={}
    for rev in ('h10','old'):
        for cmd in ('snapshot','verify','inspect'):
            args=['--directory',directory] if cmd=='verify' else ['--history',hist,'--storage',storage]+(['--directory',directory] if cmd=='snapshot' else [])
            prefix=flags+[newcli] if rev=='h10' else [oldcli]
            label=fmt+'-'+rev+'-'+cmd
            rc,out,err,w=run(label,prefix+[cmd,*args])
            check(label+'-exit', rc==0)
            if rc:continue
            value=json.loads(out)
            if rev=='old':
                current=results.get(cmd)
                if current is None:continue
                diff={k for k in set(current)|set(value) if k not in current or k not in value or current[k]!=value[k]}
                print(json.dumps(dict(parity=label,differences=sorted(diff))),flush=True)
                check(label+'-additive',not diff)
            else:
                m=value.pop('memory');results[cmd]=value
                check(label+'-keys',set(m)==(bounded if fmt=='format2' else ordinary))
                check(label+'-strings',m['version']=='irontrellis-memory/1' and m['mode']==('BOUNDED' if fmt=='format2' else 'ORDINARY'))
                check(label+'-counts',all(type(v)==int and 0<=v<2**53 for k,v in m.items() if k not in ('mode','version')))
                check(label+'-historyBytes',m['historyBytes']==hist.stat().st_size)
                print(json.dumps(dict(label=label,W=w,M=m['maxRss'],delta=w-m['maxRss'])),flush=True)
                check(label+'-rss',0<=w-m['maxRss']<=64*1024*1024)
        if rev=='h10' and directory.exists():directory.rename(work/(fmt+'-h10-target'))
    if fmt=='legacy':
        rc,out,err,w=run('ordinary-zero-contrast',flags+['--import',here/'m33-seam.mjs',newcli,'inspect','--history',hist,'--storage',storage],dict(MEM52_MEMORY='ordinary-zero'))
        check('zero contrast',rc==0 and set(json.loads(out)['memory'])==bounded and all(json.loads(out)['memory'][k]==0 for k in bounded-ordinary))
    if fmt=='format2':
        for cmd in ('snapshot','verify','inspect'):
            for count in (-1,2**53):
                label=cmd+'-'+str(count)
                target=work/(fmt+'-h10-target') if cmd=='verify' else work/('fault-'+label)
                args=['--directory',target] if cmd=='verify' else ['--history',hist,'--storage',storage]+(['--directory',target] if cmd=='snapshot' else [])
                prefix=flags+['--import',here/'m33-seam.mjs']
                rc,out,err,w=run('range-cli-'+label,prefix+[newcli,cmd,*args],dict(MEM52_MEMORY=str(count)))
                check('range cli '+label,rc!=0 and out=='' and 'READ_UNAVAILABLE' in err and 'PROJECTION_UNSUPPORTED' in err)
                check('range cli names memory '+label,'memory' in err)
                if cmd=='snapshot':target=work/('api-fault-'+label)
                rc,*_=run('range-api-'+label,prefix+[here/'m33-api.mjs',cmd,hist,storage,target],dict(MEM52_MEMORY=str(count)))
                check('range api '+label,rc==0)
print(json.dumps(dict(mismatches=mismatches)),flush=True)
sys.exit(int(bool(mismatches)))
