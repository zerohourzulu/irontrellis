// MEM-01 3B commit 1 (D26, 3B-R12; RULINGS-09 Q10), Builder's coding agent, 19 Nov 2026. TESTS-06 C10, PSEUDOCODE-06 B6,
// DESIGN-06 failure matrix ("History copy digest differs with equal head"): snapshot refuses HISTORY_CHANGED_DURING_SNAPSHOT
// when the history bytes it copied are not the bytes the replay judged (length or SHA-256), on the held format-2 route and
// the ordinary route alike, before the history manifest line: no history line, no trailer, the target left INCOMPLETE.
//  - SEAM rows (both routes x four changes): the copy seam (support/d26-copy-seam.mjs) gives the history copy other bytes
//    under an unchanged source identity: append (other length, a pure append), truncate (other length), flip (equal
//    length) and reorder (equal length and the same replayed head: the contrast a head comparison misses). Each through the
//    ops CLI (exit, stdout, stderr exact) and in-process (the thrown code, no position), and the target state exactly.
//  - REAL rows (both routes): a real append between the plan and the copy is still WALK_CHANGED (the read's own checks come
//    first); a real in-place rewrite of equal length with the mtime put back is HISTORY_CHANGED_DURING_SNAPSHOT.
//  - GOLD (both routes): an unchanged history gives the snapshot pinned at b270ad8, byte for byte, through the CLI and
//    in-process (D42: only resource fields may vary; the pinned view leaves out maxRss and the memory resource figures).
// Static fixtures (fixtures/d26-snapshot-copy: a history and its pin, made once with 3 agents and a fixed clock) keep the
// GOLD bytes reproducible.
// D26_PRINT_GOLD=1 prints the GOLD values instead of asserting them.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {attemptSnapshotCase,snapshotCase,verifySnapshot} from '../dist/operations.js';
import {WALK} from '#test-seams';
import {armCopySeam,disarmCopySeam,CHANGES} from './support/d26-copy-seam.mjs';
import {tracked} from './support/tmp.mjs';
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";

const FIXTURES=fileURLToPath(new URL('./fixtures/d26-snapshot-copy/',import.meta.url));
const OPS=fileURLToPath(new URL('../dist/ops-cli.js',import.meta.url));
const SEAM_URL=new URL('./support/d26-copy-seam.mjs',import.meta.url).href;
const sha=b=>createHash('sha256').update(b).digest('hex');
const PRINT=process.env.D26_PRINT_GOLD==='1';
const ROUTES=[['format2','BOUNDED'],['ordinary','ORDINARY']];
const CODE='HISTORY_CHANGED_DURING_SNAPSHOT';
const COPY_ERROR_DETAIL='the history copied into the snapshot is not the history that was replayed (its length or SHA-256 differs); something changed the history while the snapshot ran';
// MR-110 pins the public message for both copy and final history mismatches.
const PUBLIC_DETAIL='The history, or a file beside it, changed while it was being copied into the snapshot, so no snapshot was kept. The command stopped. The snapshot directory was started and is not complete.';
const NEXT_STEP='Make sure no gateway, restore, copy, backup or sync tool is writing to the history or the files beside it, then run snapshot again. The snapshot directory was started and is not complete. `verify` will refuse it. Delete it, then take the snapshot again.';
const STDERR=JSON.stringify({status:'REFUSED',reason:CODE,detail:PUBLIC_DETAIL,nextStep:NEXT_STEP})+'\n';
// GOLD, pinned at b270ad8 (D26_PRINT_GOLD=1): sha256 of snapshot.jsonl, its header line, and the result view.
const GOLD={
  format2:{manifest:"662316d02fca1ad6c92588f9c9be78d17207f21ef6e1d8bbcfc6c6e2f16f64bc",
    header:"{\"admissions\":0,\"allowance\":0,\"bound\":4124,\"head\":{\"canonicalTime\":1004,\"hash\":\"0x21f425a79998e784591a0453c945b7158379a408d278dbfa4342e2825d52cd75\",\"position\":4},\"restoreAuthorized\":false,\"slot\":null,\"version\":\"irontrellis-private-snapshot/2\"}\n",
    view:"{\"status\":\"PRIVATE_SNAPSHOT_CREATED\",\"format\":2,\"files\":2,\"pinnedHead\":true,\"anchors\":false,\"witnessState\":false,\"configuration\":false,\"packedFiles\":0,\"liveOrphans\":0,\"keysIncluded\":false,\"restoreAuthorized\":false,\"remoteWitnessCheck\":\"NOT_REQUIRED\",\"currentnessEstablished\":false,\"walk\":\"string\",\"memory\":{\"mode\":\"BOUNDED\",\"version\":\"irontrellis-memory/1\",\"events\":5,\"admissions\":0,\"historyBytes\":4291}}"},
  ordinary:{manifest:"cf13569777a957fb6c42ba52f8326c5224421f6d267ee984f2028c1845dcdc59",
    header:"{\"admissions\":0,\"allowance\":0,\"bound\":4124,\"head\":{\"canonicalTime\":1008,\"hash\":\"0x24f8fae747192da23e84bc48647a325d82be446b2c18e46620dd53de22992cda\",\"position\":4},\"restoreAuthorized\":false,\"slot\":null,\"version\":\"irontrellis-private-snapshot/2\"}\n",
    view:"{\"status\":\"PRIVATE_SNAPSHOT_CREATED\",\"format\":2,\"files\":2,\"pinnedHead\":true,\"anchors\":false,\"witnessState\":false,\"configuration\":false,\"packedFiles\":0,\"liveOrphans\":0,\"keysIncluded\":false,\"restoreAuthorized\":false,\"remoteWitnessCheck\":\"NOT_REQUIRED\",\"currentnessEstablished\":false,\"walk\":\"string\",\"memory\":{\"mode\":\"ORDINARY\",\"version\":\"irontrellis-memory/1\",\"events\":5,\"admissions\":0,\"historyBytes\":3804}}"},
};

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'snapshot-d26-'))));
/** A private copy of a fixture history and its pin, an empty private storage directory, and a new target path. */
function fixture(route){
  const root=temp(),src=path.join(root,'case');fs.mkdirSync(src,{mode:0o700});
  // The pin is kept as history-pin.json (the repository ignores *.jsonl.head) and written under its real name.
  for(const [from,name] of [['history.jsonl','history.jsonl'],['history-pin.json','history.jsonl.head']])fs.writeFileSync(path.join(src,name),fs.readFileSync(path.join(FIXTURES,route,from)),{mode:0o600});
  const storage=path.join(src,'storage');fs.mkdirSync(storage,{mode:0o700});
  const historyFile=path.join(src,'history.jsonl');
  return {root,historyFile,storage,source:fs.readFileSync(historyFile),location:{historyFile,storage},target:name=>path.join(root,name)};
}
/** The target, exactly: every entry (sorted), with its kind, mode and, for a file, its bytes. */
function tree(dir){
  const out=[];const walk=(d,rel)=>{for(const name of fs.readdirSync(d).sort()){const p=path.join(d,name),s=fs.lstatSync(p),r=rel===''?name:rel+'/'+name;
    if(s.isDirectory()){out.push({path:r,kind:'directory',mode:(s.mode&0o777).toString(8)});walk(p,r);}
    else out.push({path:r,kind:s.isFile()?'file':'other',mode:(s.mode&0o777).toString(8),bytes:s.size,sha256:sha(fs.readFileSync(p))});}};
  walk(dir,'');return out;
}
/** The result without the fields D42 lets vary: maxRss and the memory resource figures (counts and the mode are kept). */
function view(result){
  const {memory,youngGenerationBound,oldGenerationGrowth,walk,...rest}=result;
  return JSON.stringify({...rest,walk:typeof walk,memory:{mode:memory.mode,version:memory.version,events:memory.events,admissions:memory.admissions,historyBytes:memory.historyBytes}});
}
const childEnv=extra=>{const env={...process.env,...extra};delete env.NODE_TEST_CONTEXT;return env;};
/** The ops CLI in a child, optionally with the copy seam armed through --import (its log names each substitution). */
function cli(f,target,change){
  const log=path.join(f.root,'seam-'+path.basename(target)+'.jsonl');fs.writeFileSync(log,'');
  const node=[];
  if(change!==undefined){const pre=path.join(f.root,'arm-'+path.basename(target)+'.mjs');
    fs.writeFileSync(pre,'import fs from "node:fs";import {armCopySeam} from '+JSON.stringify(SEAM_URL)+';armCopySeam("history.jsonl",process.env.D26_CHANGE,o=>fs.appendFileSync(process.env.D26_LOG,JSON.stringify(o)+"\\n"));\n');
    node.push('--import',pathToFileURL(pre).href);}
  const r=spawnSync(process.execPath,[...node,OPS,'snapshot','--history',f.historyFile,'--storage',f.storage,'--directory',target],{encoding:'utf8',timeout:120000,env:childEnv({D26_CHANGE:change??'',D26_LOG:log})});
  return {status:r.status,signal:r.signal,stdout:r.stdout,stderr:r.stderr,seam:fs.readFileSync(log,'utf8').split('\n').filter(Boolean).map(l=>JSON.parse(l))};
}
/** The exact target a D26 refusal leaves: snapshot.jsonl holding only the header line, the copied history, empty records/. */
function assertRefusedTarget(f,dir,route,copied,what){
  assert.deepEqual(tree(dir),[
    {path:'history.jsonl',kind:'file',mode:'600',bytes:copied.length,sha256:sha(copied)},
    {path:'records',kind:'directory',mode:'700'},
    {path:'snapshot.jsonl',kind:'file',mode:'600',bytes:Buffer.byteLength(GOLD[route].header),sha256:sha(GOLD[route].header)},
  ],what+': the target holds the header line only (no history line, no trailer), the copy and an empty records/');
  assert.equal(fs.readFileSync(path.join(dir,'snapshot.jsonl'),'utf8'),GOLD[route].header,what+': snapshot.jsonl is exactly the header line');
  assert.throws(()=>verifySnapshot(dir),e=>e.code==='SNAPSHOT_INVALID',what+': verify refuses the incomplete target');
  assert.deepEqual(fs.readFileSync(f.historyFile),f.source,what+': the source history is unchanged');
}

for(const [route,mode] of ROUTES){
  test(`D26 GOLD, ${route} route (memory mode ${mode}): an unchanged history gives the snapshot pinned at b270ad8, byte for byte, in-process and through the CLI`,t=>{
    t.after(disarmCopySeam);
    const f=fixture(route),dir=f.target('snap'),made=snapshotCase({...f.location,directory:dir});
    assert.equal(made.memory.mode,mode,'the route');
    const manifest=fs.readFileSync(path.join(dir,'snapshot.jsonl')),header=manifest.toString('utf8').split('\n')[0]+'\n';
    if(PRINT){console.log('GOLD',route,JSON.stringify({manifest:sha(manifest),header,view:view(made)}));return;}
    assert.equal(sha(manifest),GOLD[route].manifest,'snapshot.jsonl is the pinned manifest');
    assert.equal(header,GOLD[route].header);
    assert.equal(view(made),GOLD[route].view,'the result is the pinned result');
    assert.deepEqual(fs.readFileSync(path.join(dir,'history.jsonl')),f.source,'the copied history is the source');
    assert.deepEqual(fs.readFileSync(path.join(dir,'history.jsonl.head')),fs.readFileSync(path.join(FIXTURES,route,'history-pin.json')),'the copied pin is the source');
    assert.equal(verifySnapshot(dir).status,'PRIVATE_SNAPSHOT_VERIFIED');
    const c=cli(f,f.target('snap-cli'));
    assert.deepEqual([c.status,c.signal,c.stderr],[0,null,''],'the CLI succeeds');
    assert.equal(view(JSON.parse(c.stdout)),GOLD[route].view,'the CLI result is the pinned result');
    assert.deepEqual(fs.readFileSync(path.join(f.target('snap-cli'),'snapshot.jsonl')),manifest,'the CLI wrote the same manifest');
    assert.deepEqual(c.seam,[],'no seam ran');
  });
  for (const change of ['flip', 'append', 'read mismatch']) {
    test(`S10 ${route}: a post-copy ${change} refuses with the history change code and leaves a missing trailer`, t => {
      t.after(disarmCopySeam);
      const f = fixture(route);
      const directory = f.target('snap');
      const note = path.join(f.storage, 'note.txt');
      fs.writeFileSync(note, 'record copy checkpoint', {mode: 0o600});
      let injected = 0;
      WALK.between = (stage, file) => {
        if (stage !== 'confirm' || file !== note || !fs.existsSync(path.join(directory, 'records', 'note.txt'))) return;
        delete WALK.between;
        // The history and pin already have their manifest lines. Only this private test fixture is changed.
        const lines = fs.readFileSync(path.join(directory, 'snapshot.jsonl'), 'utf8').trimEnd().split('\n').map(JSON.parse);
        assert.deepEqual(lines.slice(1).map(row => row.path), ['history.jsonl', 'history.jsonl.head']);
        assert.deepEqual(fs.readFileSync(path.join(directory, 'history.jsonl')), f.source);
        if (change === 'append') {
          fs.appendFileSync(f.historyFile, '\n');
        } else if (change === 'read mismatch') {
          // Isolate the digest comparison with identical real bytes and metadata.
          WALK.chunks = (name, chunks) => {
            if (name !== f.historyFile) return chunks;
            delete WALK.chunks;
            return (function* () {
              for (const chunk of chunks) yield Buffer.alloc(chunk.length);
            })();
          };
        } else {
          const fd = fs.openSync(f.historyFile, 'r+');
          try { assert.equal(fs.writeSync(fd, Buffer.from([f.source[0] ^ 1]), 0, 1, 0), 1); }
          finally { fs.closeSync(fd); }
        }
        injected++;
      };
      const result = attemptSnapshotCase({...f.location, directory});
      assert.equal(injected, 1, 'the change ran during record copy');
      assert.equal(result.ok, false);
      assert.equal(result.error.code, CODE);
      assert.equal(result.diagnostic.reason, CODE);
      assert.equal(result.diagnostic.detail, PUBLIC_DETAIL);
      assert.equal(result.diagnostic.nextStep, NEXT_STEP);
      assert.doesNotMatch(fs.readFileSync(path.join(directory, 'snapshot.jsonl'), 'utf8'), /"sha256OfLines"/);
      assert.throws(() => verifySnapshot(directory), e => e.code === 'SNAPSHOT_INVALID' && e.reason === 'TRAILER_MISSING');
    });
  }
  for(const change of Object.keys(CHANGES))
  test(`D26 SEAM, ${route} route, copy ${change}: the copied history differs from the replay identity, so the snapshot refuses ${CODE} before the history line (exit 2, exact stderr, no trailer)`,{ skip: WIN_SKIP_MODES }, t=>{
    t.after(disarmCopySeam);
    const f=fixture(route),copied=CHANGES[change](f.source);
    assert.ok(!copied.equals(f.source),'the change changes the bytes');
    if(change==='append'||change==='truncate')assert.notEqual(copied.length,f.source.length);else assert.equal(copied.length,f.source.length);
    if(change==='append')assert.deepEqual(copied.subarray(0,f.source.length),f.source,'a pure append: the replayed bytes are its prefix');
    // In-process: the thrown error and the diagnostic.
    const seen=[],dir=f.target('snap');armCopySeam('history.jsonl',change,o=>seen.push(o));
    const r=attemptSnapshotCase({...f.location,directory:dir});
    assert.deepEqual(seen,[{change,realBytes:f.source.length,copiedBytes:copied.length}],'the seam replaced the history copy once');
    assert.equal(r.ok,false,`${route} ${change}: the snapshot must refuse; it passed`);
    assert.equal(r.error.code,CODE);
    assert.equal(r.error.detail,COPY_ERROR_DETAIL,'no position: the detail is the plain text');
    assert.equal(r.error.reason,undefined);
    assert.deepEqual({...r.diagnostic},{reason:CODE,detail:PUBLIC_DETAIL,nextStep:NEXT_STEP});
    assertRefusedTarget(f,dir,route,copied,`${route} ${change} in-process`);
    assert.equal(WALK.between,undefined);assert.equal(WALK.chunks,undefined);
    // Through the CLI.
    const cdir=f.target('snap-cli'),c=cli(f,cdir,change);
    assert.deepEqual(c.seam,[{change,realBytes:f.source.length,copiedBytes:copied.length}],'the seam ran in the CLI child');
    assert.deepEqual({status:c.status,signal:c.signal,stdout:c.stdout,stderr:c.stderr},{status:2,signal:null,stdout:'',stderr:STDERR},`${route} ${change}: the CLI refuses exactly`);
    assertRefusedTarget(f,cdir,route,copied,`${route} ${change} CLI`);
  });
  test(`D26 REAL, ${route} route: a real append between the plan and the copy is still WALK_CHANGED (the read's own end check comes first); a real equal-length rewrite with its mtime put back is ${CODE}`,t=>{
    t.after(disarmCopySeam);
    // The append.
    let f=fixture(route),ran=false;
    WALK.between=stage=>{if(stage!=='plan')return;delete WALK.between;fs.appendFileSync(f.historyFile,f.source.subarray(f.source.lastIndexOf(10,f.source.length-2)+1));ran=true;};
    let r=attemptSnapshotCase({...f.location,directory:f.target('snap')});
    assert.ok(ran,'the history was appended to between the plan and the copy');
    assert.equal(r.ok,false);assert.equal(r.error.code,'WALK_CHANGED',`${route}: a real append is caught by the read (got ${r.error?.code})`);
    // The in-place rewrite: same inode, same length, the mtime put back (whole seconds, so it is exact); ctime moves.
    f=fixture(route);ran=false;const when=1700000000;fs.utimesSync(f.historyFile,when,when);
    const rewritten=CHANGES.reorder(f.source);
    WALK.between=stage=>{if(stage!=='plan')return;delete WALK.between;const fd=fs.openSync(f.historyFile,'r+');try{fs.writeSync(fd,rewritten,0,rewritten.length,0);}finally{fs.closeSync(fd);}fs.utimesSync(f.historyFile,when,when);ran=true;};
    const dir=f.target('snap');r=attemptSnapshotCase({...f.location,directory:dir});
    assert.ok(ran,'the history was rewritten in place between the plan and the copy');
    assert.equal(r.ok,false,`${route}: the snapshot must refuse; it passed`);
    assert.equal(r.error.code,CODE,`${route}: got ${r.error?.code}`);
    assert.equal(fs.readFileSync(path.join(dir,'snapshot.jsonl'),'utf8'),GOLD[route].header,'no history line, no trailer');
    assert.deepEqual(fs.readFileSync(path.join(dir,'history.jsonl')),rewritten,'the copy holds the rewritten bytes');
  });
}
