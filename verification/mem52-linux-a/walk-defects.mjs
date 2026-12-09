// Port of m34-cli-defects207. The two processes see the same private directory and history.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
const [old, current, fixtures] = process.argv.slice(2);
const history = path.resolve(fixtures,'fixture-per-call09/case/history.jsonl');
const write = (p, content='abc') => fs.writeFileSync(p,content,{mode:0o600});
const dir = p => fs.mkdirSync(p,{mode:0o700,recursive:true});
function fixtureDigest(root) {
  const hash=createHash('sha256');
  function collect(folder) {
    for (const name of fs.readdirSync(folder).sort()) {
      const p=path.join(folder,name), stat=fs.lstatSync(p);
      const body=stat.isSymbolicLink()?fs.readlinkSync(p):stat.isFile()?createHash('sha256').update(fs.readFileSync(p)).digest('hex'):null;
      hash.update(JSON.stringify([path.relative(root,p),stat.mode,stat.nlink,body])+'\n');
      if (stat.isDirectory()) collect(p);
    }
  }
  collect(root);
  return hash.digest('hex');
}
// MR-427 (S02 tightened): the current tree's closed refusal table of record; a code's errorReason must be one of its listed reasons.
const REGISTRY = JSON.parse(fs.readFileSync(path.resolve(current, 'scripts/refusal-registry.json'), 'utf8')).pairs['mcp-gateway'];
// MR-452: none of AT-M34's refusals carries an errorReason, so MR-427's closed-set clause is checked here on planted refusals:
// an errorReason outside the code's closed set must fail, a listed one must pass. Then check() uses the same clause.
function closedErrorReason(name, now) {
  if (now.errorReason===undefined) return;
  const allowed=REGISTRY[now.reason] ?? [];
  assert.ok(allowed.includes(now.errorReason) || allowed.includes('(computed)') && /^[A-Z][A-Z0-9_]*$/.test(now.errorReason), name+': errorReason '+now.errorReason+' is in '+now.reason+"'s closed set "+JSON.stringify(allowed));
}
assert.throws(()=>closedErrorReason('planted',{reason:'RECORD_CAPACITY',errorReason:'NOT_A_CLOSED_REASON'}),/planted: errorReason NOT_A_CLOSED_REASON is in RECORD_CAPACITY's closed set/);
closedErrorReason('planted',{reason:'RECORD_CAPACITY',errorReason:'LIVE_ORPHANS'});
console.log(JSON.stringify({historySha:createHash('sha256').update(fs.readFileSync(history)).digest('hex')}));
function check(name,setup,expected) {
  const root=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'m34-defect-')));
  try {
    setup(root);
    const before=fixtureDigest(root);
    console.log(JSON.stringify({name,fixtureSha256:before,rootEnumeration:fs.readdirSync(root)}));
    let oracle;
    for (const tree of [old,current]) {
      const argv=[path.resolve(tree,'packages/mcp-gateway/dist/ops-cli.js'),'inspect','--history',history,'--storage',root];
      const child=spawnSync(process.execPath,argv,{encoding:'utf8',timeout:180000});
      assert.ifError(child.error);
      console.log(JSON.stringify({tree,name,argv,status:child.status,stdout:child.stdout,stderr:child.stderr}));
      const reason = child.status===0 ? undefined : JSON.parse(child.stderr).reason;
      if (reason!==expected || child.status!==(expected===undefined?0:2) || reason!==undefined && child.stdout!=='') process.exitCode=1;
      if (tree===old) oracle=child.status===0 ? null : JSON.parse(child.stderr);
      // MR-335 class S (TRIAGE 5 Dec row 5): the current tree adds detail and nextStep on purpose; the old/new oracle is the closed {status, reason}.
      else if (expected!==undefined) {
        const now=JSON.parse(child.stderr), closed=({status,reason})=>({status,reason});
        assert.deepEqual(closed(now),closed(oracle));
        // MR-427: what the current tree added is checked too: a non-empty detail, and any errorReason from the code's closed set.
        assert.ok(typeof now.detail==='string' ? now.detail.trim()!=='' : now.detail!==null && typeof now.detail==='object' && Object.keys(now.detail).length>0, name+': the current refusal carries a non-empty detail: '+child.stderr);
        closedErrorReason(name, now);
      }
      assert.equal(fixtureDigest(root),before);
    }
  } finally { fs.rmSync(root,{recursive:true}); }
}
check('root-overlong',r=>write(path.join(r,'x'.repeat(201))),'RECORD_NAME_INVALID');check('root-dot',r=>write(path.join(r,'.hidden')),'RECORD_NAME_INVALID');
check('symlink',r=>{write(path.join(r,'target'));fs.symlinkSync('target',path.join(r,'link'))},'PRIVATE_FILE_INVALID');check('hardlink',r=>{write(path.join(r,'a'));fs.linkSync(path.join(r,'a'),path.join(r,'b'))},'PRIVATE_FILE_INVALID');check('not-private',r=>{write(path.join(r,'a'));fs.chmodSync(path.join(r,'a'),0o644)},'PRIVATE_FILE_INVALID');check('not-regular',r=>dir(path.join(r,'folder')),'PRIVATE_FILE_INVALID');check('oversized',r=>write(path.join(r,'a'),Buffer.alloc(131073)),'PRIVATE_FILE_INVALID');
check('bad-barrier-folder',r=>dir(path.join(r,'barriers','bad')),'RECORD_NAME_INVALID');check('barrier-folder-public',r=>{dir(path.join(r,'barriers','a'.repeat(64)));fs.chmodSync(path.join(r,'barriers','a'.repeat(64)),0o755)},'STORAGE_UNAVAILABLE');
for(const n of[1024,1025])check('barrier-count-'+n,r=>{const d=path.join(r,'barriers','a'.repeat(64));dir(d);for(let i=0;i<n;i++)write(path.join(d,`barrier-${i}.json`));},n===1024?undefined:'RECORD_CAPACITY');
check('bad-barrier-record',r=>{const d=path.join(r,'barriers','a'.repeat(64));dir(d);write(path.join(d,'not-a-barrier'))},'RECORD_NAME_INVALID');
for(const reverse of[false,true])check('name-before-privacy-'+reverse,r=>{const actions=[()=>write(path.join(r,'.bad')),()=>{write(path.join(r,'normal'));fs.chmodSync(path.join(r,'normal'),0o644)}];for(const f of(reverse?actions.reverse():actions))f()},'RECORD_NAME_INVALID');
check('barrier-before-root-privacy',r=>{write(path.join(r,'normal'));fs.chmodSync(path.join(r,'normal'),0o644);dir(path.join(r,'barriers','bad'))},'RECORD_NAME_INVALID');
for(const badFirst of[true,false])check('sorted-barrier-defects-'+badFirst,r=>{const d=path.join(r,'barriers',badFirst?'b'.repeat(64):'a'.repeat(64));dir(d);for(let i=0;i<1025;i++)write(path.join(d,`barrier-${i}.json`));dir(path.join(r,'barriers',badFirst?'0bad':'zbad'))},badFirst?'RECORD_NAME_INVALID':'RECORD_CAPACITY');
