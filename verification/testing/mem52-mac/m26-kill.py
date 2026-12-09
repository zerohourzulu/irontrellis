"""Kill isolated workers at the notification emitted inside each named hook."""
import hashlib, json, os, selectors, signal, stat, subprocess, sys
from pathlib import Path
node, parent = map(lambda x:Path(x).resolve(),sys.argv[1:])
parent.mkdir(mode=0o700,exist_ok=False)
here=Path(__file__).resolve().parent
cli=[str(node),'--conditions=irontrellis-test','--experimental-strip-types']
errors=[]
def tree(base):
    results=[]
    for p in sorted(base.rglob('*')):
        s=p.lstat()
        row=dict(name=str(p.relative_to(base)),mode=oct(s.st_mode),uid=s.st_uid,nlink=s.st_nlink,size=s.st_size)
        if stat.S_ISREG(s.st_mode):row.update(sha256=hashlib.sha256(p.read_bytes()).hexdigest())
        if stat.S_ISLNK(s.st_mode):row.update(link=os.readlink(p))
        results.append(row)
    return results
for stage,mutant in [('before-create',False),('before-unlink',False),('writing',False),('copying',False),('before-unlink',True)]:
    base=parent/(stage+('-mutant' if mutant else ''));base.mkdir(mode=0o700)
    args=cli+(['--import',str(here/'m26-mutants.mjs')] if mutant else [])+[str(here/'m26-kill-worker.mjs'),str(base),stage]
    with subprocess.Popen(args,env={**os.environ,'MEM52_CONTROL':'named' if mutant else ''},stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as child:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(child.stdout,selectors.EVENT_READ)
                assert sel.select(20), 'worker did not reach hook'
            ready=child.stdout.readline()
            assert ready and json.loads(ready)=={'ready':stage}, (stage,ready,child.stderr.read())
            child.send_signal(signal.SIGKILL)
            stdout,stderr=child.communicate(timeout=10)
            assert child.returncode==-signal.SIGKILL
            print(json.dumps(dict(argv=args,stage=stage,ready=ready,exit=child.returncode,stdout=stdout,stderr=stderr)),flush=True)
        finally:
            if child.poll() is None:child.kill();child.wait()
    after=tree(base)
    print(json.dumps(dict(stage=stage,mutant=mutant,residue=after)),flush=True)
    if stage!='before-unlink':
        assert after==[]
        continue
    assert len(after)==2 and stat.S_ISDIR(int(after[0]['mode'],8))
    leaf=base/after[1]['name']
    assert leaf.name=='body' and leaf.is_file()
    if mutant:
        assert b'M26-kill-test-body' in leaf.read_bytes()
        print('named-before-unlink mutant left test record bytes',flush=True)
        continue
    assert leaf.stat().st_size==0
    immediate=cli+[str(here/'m26-kill-worker.mjs'),str(base),'next']
    first=subprocess.run(immediate,capture_output=True,text=True)
    assert first.returncode==0
    print(json.dumps(dict(argv=immediate,exit=first.returncode,stdout=first.stdout,stderr=first.stderr,
                          loneDeadDirectoryRemains=leaf.exists())),flush=True)
    if leaf.exists():errors.append('next pass left lone empty dead run')
    nonempty=base/'mem01-record-work-LOOK01';nonempty.mkdir(mode=0o700)
    (nonempty/'body').write_bytes(b'keep');(nonempty/'body').chmod(0o600)
    (base/'mem01-record-work-LINK01').symlink_to(nonempty,target_is_directory=True)
    for i in range(70):(base/('lookalike-%03d'%i)).touch(mode=0o600)
    before=tree(base)
    next_args=cli+[str(here/'m26-kill-worker.mjs'),str(base),'next']
    p=subprocess.run(next_args,capture_output=True,text=True)
    print(json.dumps(dict(argv=next_args,exit=p.returncode,stdout=p.stdout,stderr=p.stderr)),flush=True)
    assert p.returncode==0
    seen=json.loads(p.stdout)['scannedEntries'];assert seen<=64
    kept=tree(base)
    stale=Path(after[0]['name'])
    ignore=lambda row:Path(row['name'])==stale or stale in Path(row['name']).parents
    assert [r for r in kept if not ignore(r)]==[r for r in before if not ignore(r)]
    stale_left=(base/stale).exists()
    print(json.dumps(dict(nextScan=seen,staleRemains=stale_left,preservedOtherEntries=len([r for r in kept if not ignore(r)]))),flush=True)
    if stale_left:errors.append('next pass left empty dead run')
print(json.dumps(dict(failures=errors)))
sys.exit(int(bool(errors)))
