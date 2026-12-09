"""Run as the ordinary test account with an externally provisioned empty body."""
import json, os, stat, subprocess, sys
from pathlib import Path
node, parent=map(lambda arg:Path(arg).resolve(),sys.argv[1:])
body=parent/'mem01-record-work-FOREIG'/'body'
def evidence():
    info=body.lstat()
    return dict(uid=info.st_uid,dev=info.st_dev,ino=info.st_ino,mode=info.st_mode,size=info.st_size,nlink=info.st_nlink)
before=evidence()
assert stat.S_ISREG(before['mode']) and before['size']==0 and before['nlink']==1
if before['uid']==os.geteuid():
    print(json.dumps(dict(status='BLOCKED',expected='a different owner',fixture=before,runnerUid=os.geteuid())))
    sys.exit(77)
args=[str(node),'--conditions=irontrellis-test',str(Path(__file__).with_name('m26-kill-worker.mjs')),str(parent),'next']
p=subprocess.run(args,capture_output=True,text=True)
print(json.dumps(dict(argv=args,exit=p.returncode,stdout=p.stdout,stderr=p.stderr,before=before,after=evidence())))
assert p.returncode==0 and json.loads(p.stdout)['scannedEntries']<=64 and before==evidence()
