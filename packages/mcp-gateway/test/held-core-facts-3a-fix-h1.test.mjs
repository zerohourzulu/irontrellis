// MEM-01 Stage 3A, fix H1 of the blind review 3A-01 (Builder's coding agent, 18 Nov 2026). PSEUDOCODE-06 common custody:
// "Keep a presence bit for a thrown value, including undefined". The gateway owner's close (held-core-facts.ts) kept its
// end-check failure in a variable tested against undefined, so an end check that threw undefined let close return
// normally; snapshot then went on to its trailer. Rows: the actual owner, and the three commands (snapshot, full verify,
// inspect) at their CLI entry functions, each with a thrown undefined alone and followed by a close error. Each asserts
// the private primary (the thrown value itself, or FACTS_AND_CLOSE_FAILED whose primary is undefined), the existing public
// failure (the snapshot diagnostic of a thrown undefined), the ledger closing FAILED, and no trailer or success result.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {syncBuiltinESMExports} from 'node:module';
import {createLocalDomain,createLocalOwner,openLocalOwner,loadOwnerKeyFile,ownerKeyPathFor,anchorHead,localAnchorLog,anchorsPathFor} from '@ramex-labs/irontrellis';
import {openHistoryStore} from '../../core/dist/store.js';
import {OwnerMemoryLedger} from '../../core/dist/owner-memory-ledger.js';
import {primaryCleanupFailure} from '../../core/dist/mem-internal/cleanup-error.js';
import {openGatewayCoreFacts} from '../dist/held-core-facts.js';
import {setup} from './fixtures.mjs';
import {createGateway} from '../dist/gateway.js';
import {attemptSnapshotCase,packCase,verifySnapshot} from '../dist/operations.js';
import {inspectCaseWithOwnedFacts} from '../dist/inspect-owned.js';
import {snapshotFailureDiagnostic} from '../dist/snapshot-public-error.js';
import {tracked} from './support/tmp.mjs';

const temp=()=>fs.realpathSync(tracked(fs.mkdtempSync(path.join(os.tmpdir(),'gw-3a-h1-'))));
let tick=1000;const now=()=>++tick;
async function heldHistory(){
  const historyFile=path.join(temp(),'history.jsonl'),config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
async function packedCase(){
  const root=temp(),f=await setup(path.join(root,'case')),g=await createGateway({...f.config,local:f.local});
  assert.equal((await g.run('create_incident_ticket',{title:'Investigate incident 42'})).status,'RESPONSE_RETAINED');
  await g.close();assert.equal((await packCase(f.configFile)).committed.length,1);
  return {...f,root,location:{historyFile:f.local.historyFile,storage:f.config.storage}};
}
/** The gateway owner's end check at close (held-core-facts.js stable() called from close()) throws undefined once. */
const END_CHECK=/at stable \([^)\n]*held-core-facts\.js[\s\S]*?at Object\.close \([^)\n]*held-core-facts\.js/;
function armEndCheck(){const original=fs.fstatSync;const state={fired:0};
  fs.fstatSync=function(...a){if(state.fired===0&&END_CHECK.test(new Error().stack??'')){state.fired++;throw undefined;}return original.apply(this,a);};syncBuiltinESMExports();
  return {state,restore(){fs.fstatSync=original;syncBuiltinESMExports();}};}
/** Records every stage-3A ledger's close outcome; optionally its close throws CLOSE_FAULT once after the real close. */
function watchLedgers(closeFault){const P=OwnerMemoryLedger.prototype,original=P.close,seen=[];let armed=closeFault!==undefined;
  P.close=function(...a){const first=this.closeOutcome().disposition==='OPEN';try{return original.apply(this,a);}finally{const o=this.closeOutcome();if(first&&o.disposition!=='UNRECORDED')seen.push(o.disposition);if(armed&&first&&o.disposition!=='UNRECORDED'){armed=false;throw closeFault;}}};
  return {seen,fired:()=>!armed,restore(){P.close=original;}};}
const traceStack=fn=>{const limit=Error.stackTraceLimit;Error.stackTraceLimit=200;try{return fn();}finally{Error.stackTraceLimit=limit;}};
/** Runs fn with the end check throwing undefined (and, if given, a ledger close error after it). */
function faulted(fn,closeFault){const end=armEndCheck(),watch=watchLedgers(closeFault);let threw=false,value,result;
  try{traceStack(()=>{try{result=fn();}catch(e){threw=true;value=e;}});}finally{end.restore();watch.restore();}
  return {threw,value,result,fired:end.state.fired,dispositions:watch.seen,closeFaultFired:watch.fired()};}
/** The private primary: undefined alone, or FACTS_AND_CLOSE_FAILED [undefined, CLOSE_FAULT] (its primary is undefined). */
function assertPrimary(value,closeFault,where){
  if(closeFault===undefined){assert.equal(value,undefined,where+': the thrown undefined itself');return;}
  const inner=[value,...(value instanceof AggregateError&&value.message!=='FACTS_AND_CLOSE_FAILED'?value.errors:[])].find(e=>e instanceof AggregateError&&e.message==='FACTS_AND_CLOSE_FAILED');
  assert.ok(inner!==undefined,where+': FACTS_AND_CLOSE_FAILED reaches the caller');
  assert.equal(inner.errors.length,2);assert.equal(inner.errors[0],undefined,where+': undefined stays primary');assert.equal(inner.errors[1],closeFault,where+': the close error is attached second');
  assert.equal(primaryCleanupFailure(value),undefined,where+': the displayed primary is undefined, not the close error');
}

for(const withClose of [false,true])
test(`H1 owner: a thrown undefined at the gateway end check${withClose?' followed by a ledger close error':''} keeps its presence: close throws, the ledger closes FAILED`,async()=>{
  const h=await heldHistory(),acquired=openGatewayCoreFacts(h,{workParent:temp()},true);acquired.facts.identity();
  const CLOSE_FAULT=withClose?new Error('CLOSE_FAULT'):undefined;
  const r=faulted(()=>acquired.close(),CLOSE_FAULT);
  assert.equal(r.fired,1,'the end check threw undefined once');
  assert.equal(r.threw,true,'close does not return normally');
  assertPrimary(r.value,CLOSE_FAULT,'owner');
  assert.deepEqual(r.dispositions,['FAILED']);assert.equal(acquired.ledger.closeOutcome().disposition,'FAILED');
  assert.doesNotThrow(()=>acquired.close(),'a repeated close does nothing');
});

const commands={
  snapshot(c,dir,fault){const r=faulted(()=>attemptSnapshotCase({...c.location,directory:dir,configFile:c.configFile}),fault);
    assert.equal(r.fired,1,'the end check threw undefined once');assert.equal(r.threw,false,'attemptSnapshotCase reports, never throws');
    assert.equal(r.result.ok,false,'no success result');assertPrimary(r.result.error,fault,'snapshot');
    assert.deepEqual(r.result.diagnostic,snapshotFailureDiagnostic(undefined,'INCOMPLETE'),'the existing public failure of a thrown undefined before the trailer');
    const manifest=fs.readFileSync(path.join(dir,'snapshot.jsonl'),'utf8').trim().split('\n').map(l=>JSON.parse(l));
    assert.equal(manifest.some(row=>Object.keys(row).sort().join(',')==='files,sha256OfLines'),false,'no trailer');
    assert.throws(()=>verifySnapshot(dir),e=>e?.code==='SNAPSHOT_INVALID'&&e?.reason==='TRAILER_MISSING','verify refuses the incomplete directory (no trailer)');
    return r;},
  verify(c,dir,fault,good){const r=faulted(()=>verifySnapshot(good),fault);
    assert.equal(r.fired,1,'the end check threw undefined once');assert.equal(r.threw,true,'no success result');assertPrimary(r.value,fault,'verify');return r;},
  inspect(c,dir,fault){const r=faulted(()=>inspectCaseWithOwnedFacts({...c.location,configFile:c.configFile}),fault);
    assert.equal(r.fired,1,'the end check threw undefined once');assert.equal(r.threw,true,'no success result');assertPrimary(r.value,fault,'inspect');return r;},
};
for(const command of Object.keys(commands))for(const withClose of [false,true])
test(`H1 ${command}: a thrown undefined at the gateway end check${withClose?' and a ledger close error':''}: the command fails with that primary, no trailer, no result; the owner ledger closes FAILED`,async()=>{
  const c=await packedCase();
  try{
    const dir=path.join(c.root,'snap'),good=path.join(c.root,'good');
    if(command==='verify')assert.equal(attemptSnapshotCase({...c.location,directory:good,configFile:c.configFile}).ok,true,'an unfaulted snapshot to verify');
    const fault=withClose?new Error('CLOSE_FAULT'):undefined,r=commands[command](c,dir,fault,good);
    assert.ok(r.dispositions.includes('FAILED'),'the owner ledger closes FAILED');
    if(withClose)assert.equal(r.closeFaultFired,true);
  }finally{try{c.owner.close();}catch{/* closed */}}
});
