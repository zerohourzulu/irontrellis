// The seal's own I/O on a real stage-3A command (the Coordinator's condition on the 'seal' hook operation: the sweeps'
// reads are kept out of reads/onRead, so a reader of the run's report must still see the bytes they read and hash).
// Builder (Claude), 20 Nov 2026. Where it is shown: the command's public result (memory/1 and the readouts beside it) is
// unchanged; with IRONTRELLIS_REPLAY_PROGRESS=1 the history owner's stage-3A ledger writes one
// irontrellis-replay-progress/1 line with phase "seal" to stderr at its first close, beside the replay progress lines the
// timing runs already record. Rows (a format-2 case from fixtures.mjs, as publication-3b-r02-seal):
//  SWEPT    snapshot, verify and inspect, each in a fresh child process with the variable set. A test wrapper on the
//           ledger's registerWorkFile adds each sealed file's length at the moment it is swept (OPEN and CLOSE inside the
//           seal points, RETIRE or QUERY otherwise), counts the files each phase checks (an unopened, empty file is checked
//           by identity only) and keeps every APPEND file. Each command writes exactly one seal line; its sweepReadBytes
//           equals the summed lengths (OPEN + CLOSE + RETIRE + QUERY), sweptFiles the files checked,
//           writeHashedBytes the APPEND files' lengths (every byte they hold was hashed as written); open 1, close 1,
//           SEALED.
//  QUIET    the same commands without the variable: nothing on stderr, and the same result keys and memory/1 keys as
//           with it (no new public key).
// Red on e4895bd3 (the parent of this change): no seal line is written (SWEPT).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {packCase} from '../dist/operations.js';
import {tracked} from './support/tmp.mjs';

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-seal-readout-'))));
const urls=[new URL('../../core/dist/owner-memory-ledger.js',import.meta.url).href,new URL('../dist/operations.js',import.meta.url).href,new URL('../dist/inspect-owned.js',import.meta.url).href];
const CHILD=`import fs from 'node:fs';
const [ledgerUrl,opsUrl,inspectUrl]=JSON.parse(process.argv[2]),c=JSON.parse(process.argv[3]);
const {OwnerMemoryLedger}=await import(ledgerUrl),{attemptSnapshotCase,verifySnapshot}=await import(opsUrl),{inspectCaseWithOwnedFacts}=await import(inspectUrl);
const L=OwnerMemoryLedger.prototype,register=L.registerWorkFile,point=L.sealPoint,close=L.close;let t;
L.registerWorkFile=function(read,kind,source){
  if(source===undefined||!this.stage3A)return register.call(this,read,kind,source);
  if(source.mode==='APPEND')t.append.push(source);
  return register.call(this,read,kind,Object.freeze({mode:source.mode,get length(){return source.length;},identity:()=>{t.files+=1;return source.identity();},confirm:before=>source.confirm(before),
    sweep:(...a)=>{const phase=t.point??(kind==='gateway-metadata'?'QUERY':'RETIRE');t.swept[phase]+=source.length;return source.sweep(...a);}}));
};
L.sealPoint=function(kind,...rest){t.point=kind;try{return point.call(this,kind,...rest);}finally{t.point=undefined;}};
L.close=function(...a){const first=this.stage3A&&this.closeOutcome().disposition==='OPEN';try{return close.apply(this,a);}finally{if(first)t.ledgers+=1;}};
const runs={snapshot:()=>{const r=attemptSnapshotCase({...c.location,directory:c.snap});if(!r.ok)throw r.error;return r.value;},verify:()=>verifySnapshot(c.snap),inspect:()=>inspectCaseWithOwnedFacts(c.location)};
for(const name of c.commands){
  t={point:undefined,swept:{OPEN:0,CLOSE:0,RETIRE:0,QUERY:0},files:0,append:[],ledgers:0};
  fs.writeSync(2,'MARK '+name+'\\n');
  let value,error;try{value=runs[name]();}catch(e){error=String(e.code)+' '+e.message;}
  console.log(JSON.stringify({name,error,keys:value===undefined?null:Object.keys(value).sort(),memoryKeys:value?.memory===undefined?null:Object.keys(value.memory).sort(),
    swept:t.swept,files:t.files,hashed:t.append.reduce((n,s)=>n+s.length,0),ledgers:t.ledgers}));
}
`;
let shared;
async function caseOnce(){
  if(shared)return shared;
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();await packCase(f.configFile);try{f.owner?.close();}catch{/* closed */}
  const script=path.join(root,'child.mjs');fs.writeFileSync(script,CHILD);
  shared={root,script,location:{historyFile:f.local.historyFile,storage:f.config.storage,configFile:f.configFile}};return shared;
}
/** One child process per command (fresh module state); returns its stdout record and its stderr lines after the mark. */
function inChild(c,name,snap,progress){
  const env={...process.env};if(progress)env.IRONTRELLIS_REPLAY_PROGRESS='1';else delete env.IRONTRELLIS_REPLAY_PROGRESS;
  const child=spawnSync(process.execPath,[c.script,JSON.stringify(urls),JSON.stringify({location:c.location,snap,commands:[name]})],{encoding:'utf8',timeout:120_000,env});
  assert.equal(child.status,0,child.stdout+child.stderr);
  const lines=child.stderr.split('\n').filter(Boolean),mark=lines.indexOf('MARK '+name);assert.notEqual(mark,-1,child.stderr);
  return {record:JSON.parse(child.stdout.trim().split('\n').pop()),stderr:lines.slice(mark+1)};
}
const sum=o=>Object.values(o).reduce((a,b)=>a+b,0);
let runs=0;
const runAll=(c,progress)=>{const snap=path.join(c.root,'snap-'+ ++runs);return ['snapshot','verify','inspect'].map(name=>({name,...inChild(c,name,snap,progress)}));};

test('SWEPT: on snapshot, verify and inspect the seal line counts the bytes actually swept (the summed lengths at OPEN + CLOSE + RETIRE + QUERY) and the APPEND bytes hashed',async ctx=>{
  const c=await caseOnce();
  for(const {name,record,stderr} of runAll(c,true)){
    const seal=stderr.map(l=>JSON.parse(l)).filter(l=>l.phase==='seal');
    assert.equal(record.error,undefined,name);assert.equal(record.ledgers,1,name);
    assert.equal(seal.length,1,name+': one seal line, stderr: '+stderr.join(' | '));
    const s=seal[0];
    assert.ok(record.swept.OPEN>0&&record.swept.CLOSE>0,name+': not vacuous '+JSON.stringify(record.swept));
    assert.deepEqual({schema:s.schema,seal:s.seal,open:s.open,close:s.close,retire:s.retire,query:s.query,sweeps:s.sweeps,sweptFiles:s.sweptFiles,sweepReadBytes:s.sweepReadBytes,writeHashedBytes:s.writeHashedBytes},
      {schema:'irontrellis-replay-progress/1',seal:'SEALED',open:1,close:1,retire:s.retire,query:s.query,sweeps:2+s.retire+s.query,sweptFiles:record.files,sweepReadBytes:sum(record.swept),writeHashedBytes:record.hashed},name);
    ctx.diagnostic(name+' swept '+JSON.stringify(record.swept)+' files '+record.files+' hashed '+record.hashed+' line '+JSON.stringify(s));
  }
});

test('QUIET: without the variable nothing reaches stderr, and the result and memory/1 keys are those of the run with it (no new public key)',async()=>{
  const c=await caseOnce();
  const loud=runAll(c,true),quiet=runAll(c,false);
  for(let i=0;i<3;i++){
    assert.deepEqual(quiet[i].stderr,[],quiet[i].name);assert.equal(quiet[i].record.error,undefined,quiet[i].name);
    assert.deepEqual({keys:quiet[i].record.keys,memoryKeys:quiet[i].record.memoryKeys},{keys:loud[i].record.keys,memoryKeys:loud[i].record.memoryKeys},quiet[i].name);
    assert.ok(!JSON.stringify(quiet[i].record.keys).includes('seal')&&!JSON.stringify(quiet[i].record.memoryKeys).includes('seal'),quiet[i].name);
  }
});
