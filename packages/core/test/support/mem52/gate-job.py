"""Coordinator-run Linux measurement. One invocation per row per case, from repo root."""
import argparse,datetime,gzip,hashlib,json,os,pathlib,platform,shutil,subprocess,sys
from pathlib import Path
def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024**2),b''):h.update(b)
    return h.hexdigest()
def history_input(path):
    h=hashlib.sha256();lines=0
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024**2),b''):h.update(b);lines+=b.count(b'\n')
    return {'sha256':h.hexdigest(),'bytes':path.stat().st_size,'lines':lines}
def seal(d):
    files=sorted(p for p in d.rglob('*') if p.is_file() and p!=d/'SHA256SUMS')
    (d/'SHA256SUMS').write_text(''.join(f'{digest(p)}  {p.relative_to(d)}\n' for p in files))
    subprocess.run(['shasum','-a','256','--strict','-c','SHA256SUMS'],cwd=d,check=True,stdout=subprocess.DEVNULL)
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('row',choices=['M41','M42']);p.add_argument('case',type=Path);p.add_argument('calls',type=int)
p.add_argument('input_sums',type=Path,help='pre-approved full fixture SHA256SUMS, relative paths rooted at case')
p.add_argument('receipt',type=Path);p.add_argument('snapshot',type=Path,help='fresh snapshot name in an existing private parent')
p.add_argument('--node',default='node');a=p.parse_args()
assert platform.system()=='Linux','schedule this job on gate1'
case=a.case.resolve();receipt=a.receipt.resolve();snapshot=a.snapshot.resolve()
assert not snapshot.exists() and (case not in snapshot.parents) and (case not in receipt.parents)
receipt.mkdir(parents=True,exist_ok=False,mode=0o700)
shutil.copyfile(a.input_sums,receipt/'INPUT-SHA256SUMS')
history=case/'history.jsonl';commit=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
driver=Path(__file__).resolve().parent;node=shutil.which(a.node);assert node
base=[node,'--conditions=irontrellis-test']
env=dict(os.environ,MEM52_CORE_DIST='1',IRONTRELLIS_TEST_RUN='with-test-seams-v1');assert not env.get('NODE_OPTIONS','').strip(),'use fresh processes on the default heap'
scratch=receipt/'scratch';scratch.mkdir(mode=0o700);env['TMPDIR']=str(scratch)
def checkinputs(label):
    with (receipt/(label+'.log')).open('w') as f:
        subprocess.run(['shasum','-a','256','--strict','-c',str(receipt/'INPUT-SHA256SUMS')],cwd=case,stdout=f,stderr=subprocess.STDOUT,check=True)
def run(name,args):
    sub=receipt/name;sub.mkdir()
    (sub/'command.json').write_text(json.dumps({'argv':args,'start':utc(),'cwd':os.getcwd(),'commit':commit,
        'inputManifestSHA256':digest(receipt/'INPUT-SHA256SUMS'),'TMPDIR':env['TMPDIR'],'MEM52_CORE_DIST':'1','IRONTRELLIS_TEST_RUN':env['IRONTRELLIS_TEST_RUN']})+'\n')
    # Stream stdout directly to disk. Large commit traces must never collect in the parent.
    with (sub/'stdout').open('wb') as stdout,(sub/'stderr').open('wb') as stderr:
        child=subprocess.Popen(args,env=env,stdout=stdout,stderr=stderr);_,status,usage=os.wait4(child.pid,0)
        code=os.waitstatus_to_exitcode(status);child.returncode=code
    (sub/'exit.json').write_text(json.dumps({'exit':code,'end':utc(),'wait4MaxRssBytes':usage.ru_maxrss*1024})+'\n')
    result=None
    with (sub/'stdout').open() as f:
        for line in f:
            if line.startswith('{"result":') or (name=='ordinary' and line.startswith('{')):result=json.loads(line)
    if result is not None:(sub/'summary.json').write_text(json.dumps(result)+'\n')
    with (sub/'stdout').open('rb') as src,gzip.open(sub/'stdout.gz','wb',compresslevel=1) as dst:shutil.copyfileobj(src,dst)
    (sub/'stdout').unlink();seal(sub)
    return code,result
started=utc()
ok=False
statuses={}
problems=[]
try:
    checkinputs('before')
    h=history_input(history)
    if a.row=='M41' and a.calls==14268:assert h=={'lines':42819,'bytes':91544996,'sha256':'cafc5395ee4e35d9554925e39a1f53f27e41460b6aff7b23c833c3894a62041c'}
    meta={'input':h,'calls':a.calls,'commit':commit,'node':subprocess.check_output([node,'--version'],text=True).strip(),'host':platform.uname()._asdict()}
    (receipt/'metadata.json').write_text(json.dumps(meta)+'\n')
    oracle='-'
    if a.row=='M41':
        code,r=run('ordinary',base+[str(driver/'core-case.mjs'),'ordinary',str(history)])
        if code==0:
            assert r and 'error' not in r and r['input']==h and r['admissions']==a.calls
            oracle=str(receipt/'ordinary/summary.json')
        elif 'heap out of memory' not in (receipt/'ordinary/stderr').read_text(errors='replace').lower():
            raise ValueError('ordinary replay failed without a documented default-heap exhaustion')
    budget='default' if a.row=='M41' else 'paged'
    args=base+(['--expose-gc'] if a.row=='M42' else [])
    code,r=run('pass',args+[str(driver/'core-case.mjs'),'gc' if a.row=='M42' else 'replay',str(history),oracle,budget])
    def check(name,code,r):
        statuses[name]=code
        if not r or 'memory' not in r.get('result',{}):
            problems.append(f'{name}: incomplete result')
            return
        m=r['result']['memory']
        for field,value in [('events',h['lines']),('historyBytes',h['bytes']),('admissions',a.calls)]:
            if m.get(field)!=value:problems.append(f'{name}: {field} differs from fixture')
        if oracle!='-' and m.get('stateRecords')!=json.loads(Path(oracle).read_text())['stateRecords']:
            problems.append(f'{name}: stateRecords differs from ordinary replay')
    check('pass',code,r)
    for cmd in (['snapshot','verify','inspect'] if a.row=='M41' else ['snapshot','verify']):
        code,r=run(cmd,args+[str(driver/'gate-command.mjs'),a.row,cmd,str(case),str(snapshot),str(a.calls)])
        check(cmd,code,r)
    ok=all(code==0 for code in statuses.values()) and not problems
except BaseException as error:
    problems.append(repr(error))
    raise
finally:
    try:
        checkinputs('after')
    except BaseException as error:
        ok=False
        problems.append('fixture digest check after job: '+repr(error))
        raise
    finally:
        (receipt/'exit.json').write_text(json.dumps({'exit':0 if ok else 1,'start':started,'end':utc(),
            'commandExits':statuses,'problems':problems})+'\n')
        seal(receipt)
sys.exit(0 if ok else 1)
