"""Run one M16 history and seal its per-event evidence. Use flock on Linux."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import subprocess
import sys

p = argparse.ArgumentParser()
p.add_argument('node', type=Path)
p.add_argument('fixture', type=Path)
p.add_argument('receipt', type=Path)
p.add_argument('--mode', choices=['full','counts'], default='full')
p.add_argument('--variant', default='valid')
p.add_argument('--control', choices=['none', 'foreign', 'walk'], default='none')
a = p.parse_args()
repo = Path(__file__).resolve().parents[2]
dest = a.receipt.resolve()
dest.mkdir(parents=True, exist_ok=False)
node = a.node.resolve()
fixture = a.fixture.resolve()
def output(*cmd):
    return subprocess.check_output(cmd, cwd=repo, text=True).strip()
def stamp():
    return output('date','-u','+%Y-%m-%dT%H:%M:%SZ')
def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as file:
        for part in iter(lambda: file.read(1 << 20), b''):
            h.update(part)
    return h.hexdigest()

support = repo/'packages/core/test/support'
runner = support/'mem52-m16.mjs'
cmd = [str(node),'scripts/with-test-seams.mjs','--experimental-strip-types',
       str(runner.relative_to(repo)),str(fixture),str(dest),a.variant,a.control,a.mode]
if platform.system() == 'Linux' and a.mode == 'full':
    cmd = ['flock','/root/mem52-heap.lock',*cmd]
inputs = [*sorted(path for path in fixture.iterdir() if path.is_file()), node,
          *[support/name for name in ['mem52-read-observer.mjs','mem52-m16-observer.mjs','mem52-m16.mjs']],
          Path(__file__).resolve(),repo/'scripts/with-test-seams.mjs']
env = dict(os.environ, TMPDIR=str(dest/'temp'), IRONTRELLIS_REPLAY_PROGRESS='1' if a.mode=='full' else '0')
Path(env['TMPDIR']).mkdir()
meta = {'start':stamp(),'uname':output('uname','-a'),'node':output(str(node),'-v'),
        'cwd':str(repo),'head':output('git','rev-parse','HEAD'),'tree':output('git','rev-parse','HEAD^{tree}'),
        'status':output('git','status','--short','--untracked-files=no'),'command':shlex.join(cmd),
        'environment':{k:env[k] for k in ['TMPDIR','IRONTRELLIS_REPLAY_PROGRESS']},
        'inputs':{str(f):sha(f) for f in inputs}}
assert meta['node']=='v24.19.0'
(dest/'metadata.json').write_text(json.dumps(meta,indent=2)+'\n')
with (dest/'stdout').open('wb') as out, (dest/'stderr').open('wb') as err:
    result = subprocess.run(cmd,cwd=repo,env=env,stdout=out,stderr=err)
meta.update(exit=result.returncode,end=stamp())
(dest/'metadata.json').write_text(json.dumps(meta,indent=2)+'\n')
Path(env['TMPDIR']).rmdir()
files = sorted(f for f in dest.iterdir() if f.is_file())
(dest/'SHA256SUMS').write_text(''.join(f'{sha(f)}  {f.name}\n' for f in files))
subprocess.run(['shasum','-a','256','-c','SHA256SUMS'],cwd=dest,check=True)
print(f'{dest.name} exit {result.returncode}', flush=True)
sys.exit(result.returncode)
