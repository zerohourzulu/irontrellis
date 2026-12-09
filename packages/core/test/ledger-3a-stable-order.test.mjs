// MEM-01 Stage 3A, Coordinator sweep (18 Nov 2026; Builder's coding agent), after the stop-the-line regression (record-store
// body slabs enumerated in eviction order). Every counted or versioned provider of a stage-3A owner must enumerate in a
// stable order: an operation that does not move a provider's version leaves its enumeration identical (same stores, same
// order), and an access-only operation (reads, cache hits, lookups) moves no version. One generic check
// (support/stable-order.mjs) runs over every provider registered on the ledger: a runtime with a two-slab body budget (the
// slabs rotate), access-only reads of committed and evicted bodies and of the logical index, writes that keep the slab
// set, and held format-2 facts with anchors (the held owner's, the anchored route's and the replay's providers) under
// access-only queries. A planted provider that reorders on access is caught (last row); the stop-the-line contrast is
// this file at the commit before the slab fix.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {BackingVersion} from '../src/backing-version.ts';
import {dedicatedBuffer} from '../src/staging-buffer.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {recordingLedgerClass,checkStable} from './support/stable-order.mjs';
import {tracked} from './support/tmp.mjs';

const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-stable-order-')));
const Recording=recordingLedgerClass();
test('stable order: every runtime provider keeps its enumeration under access-only reads and under writes that keep its set (the body slabs rotate)',()=>{
  const l=new Recording({stage3A:true}),s=createOrdinaryReplayState(FORMAT2);
  installEntityRuntime(s,{memoryLedger:l,tempParent:temp(),bodyBudgetBytes:2*1024*1024,keepMemoryLedgerOpen:true});const rt=entityRuntime(s);
  const body='y'.repeat(400),put=i=>{rt.begin();rt.store.put('agent','agent:'+i,{id:'agent:'+i,note:body});rt.index.set('names','n'+(i%50));rt.commit();};
  for(let i=0;i<8000;i++)put(i);
  assert.equal(rt.store.metrics().bodiesInMemory,2*1024*1024,'both slabs in use');assert.ok(rt.store.metrics().workFileLiveBytes>0,'bodies evicted');
  const counted=[...l.providers].filter(([,p])=>p.version!==undefined).map(([n])=>n);
  for(const name of ['storeBodies','storeTables','logicalLookup','logicalPending','eventTables','eventStaging','selector','knownRoots'])assert.ok(counted.includes(name),name+' is checked');
  const reads=()=>{for(let k=0;k<400;k++){const i=(k*37)%8000;assert.equal(rt.store.get('agent','agent:'+i)?.id,'agent:'+i);rt.store.has('agent','agent:'+i);}
    for(let k=0;k<50;k++)rt.index.has('names','n'+k);rt.index.size('names');};
  for(let round=0;round<5;round++){
    const checked=checkStable(l.providers,reads,{accessOnly:true});assert.ok(checked.length>=counted.length-1,'every versioned provider checked ('+checked.length+')');
    checkStable(l.providers,()=>{for(let i=0;i<300;i++)put(8000+round*300+i);},{accessOnly:false});
  }
  rt.close();l.close();
});
let tick=1000;const now=()=>++tick;
async function anchored(){
  const historyFile=path.join(temp(),'history.jsonl'),config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
test('stable order: held format-2 facts with anchors: every provider keeps its enumeration and version under access-only queries',async()=>{
  const h=await anchored(),l=new Recording({stage3A:true}),fd=fs.openSync(h,'r'),afd=fs.openSync(h+'.anchors','r');
  try{const f=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:h+'.anchors'},pin:{bytes:new Uint8Array(fs.readFileSync(h+'.head')),label:h+'.head'}},witness:false},{workParent:temp(),memoryLedger:l});
    for(const name of ['heldCompanionBytes','storeBodies','knownRoots'])assert.ok(l.providers.has(name),name+' registered');
    assert.ok([...l.providers.keys()].some(n=>String(n).startsWith('inspectAnchor:')||String(n).startsWith('inspectMetadata:')),'the anchored route registered');
    for(let i=0;i<3;i++)checkStable(l.providers,()=>{f.identity();f.capacity();f.dutySummary();f.positions([0,1,2,3]);},{accessOnly:true});
    f.close();}
  finally{fs.closeSync(fd);fs.closeSync(afd);}
  l.close();
});
test('stable order, planted fault: a provider that reorders its stores on access, or moves its version on a read, is reported',()=>{
  const l=new Recording({stage3A:true}),a=dedicatedBuffer(8),b=dedicatedBuffer(8),v=new BackingVersion();let shown=[a,b];
  l.registerCounted('planted',()=>shown,()=>v.value,'tables');
  assert.throws(()=>checkStable(l.providers,()=>{shown=[b,a];},{accessOnly:true}),e=>e.message==='STABLE_ORDER_VIOLATION planted: the enumeration changed while the version did not');
  assert.throws(()=>checkStable(l.providers,()=>{v.bump();},{accessOnly:true}),e=>e.message==='STABLE_ORDER_VIOLATION planted: an access-only operation moved the version');
  assert.deepEqual(checkStable(l.providers,()=>{shown=[a,b];v.bump();},{accessOnly:false}),['planted'],'a reorder that moves the version is allowed');
});
