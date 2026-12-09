// MEM-01 3B commit 5b (3B-R05; PSEUDOCODE-06 B1 sealPoint, B2 "before CLOSE settle" and report entry; TESTS-06 B6, B7;
// RULINGS-07 S3-11, IMP-2): settle before both seal points (OPEN, CLOSE) and at report entry, outside sampling; order:
// finalize iterators, settle, fresh files and claims, outer token, sweep; a refused re-entry never replaces a kept write
// error. Builder (Claude), 20 Nov 2026. IO = RecordStoreError READ_UNAVAILABLE / WORK_FILE_IO (EIO).
// Rows:
//  B7 OPEN/CLOSE  two dirty names (and a one-entry table: the first written at eviction); the first write succeeds, the
//                 second fails IO in the settle of the seal point: IO primary, the first value written once, no token taken
//                 (no phase counted, CLOSE not passed), no claims read, FAILED, NOT_SEALED, every file closed; size, every
//                 report, a new iterator and the settle rethrow the same IO. At CLOSE a second table's open iterator is
//                 finalized first and its index compaction RETIREs the old files (allowed) before the failing settle.
//  ORDER          an open iterator at CLOSE: finalized (its resume refuses FACTS_CLOSED), its compaction retires the old
//                 files and makes new ones, a dirty value is settled, and the CLOSE claims and sweep take the new files:
//                 SEALED, the settled value in the index.
//  REPORT         each report entry (work-file inputs and values, allocation samples, backing, snapshot, the runtime's
//                 inventory) settles once before reading: the dirty value is in the index and its file length grew; no
//                 refusal; the owner then seals. Contrast: a sample that starts a settle (it refuses inside the first).
//  NESTED         a provider that calls settle during a sample: refused SOURCE_INDEX_MUTATION_DURING_READ, nothing written;
//                 a settle inside a settle refuses too; a kept IO is rethrown by settle, not replaced by a refusal.
//  OWNER          a real format-2 held history on a stage-3A ledger: OPEN and CLOSE settle (participants 1), the memory
//                 report settles, no refusal, SEALED. D7: option-off and ledger-less owners register no participant.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {CounterTier,COUNTER_UNITS} from '../src/counter-tier.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {TRELLIS_FORMAT} from '../src/events.ts';
import {FORMAT1_TEST_TOOLING} from '../src/internal-format1.ts';
import {recordHash} from '../src/hash.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {createOrdinaryReplayState} from '../src/state.ts';
import {FORMAT2} from '../src/s1/foundation.ts';
import {installEntityRuntime,entityRuntime} from '../src/entity-runtime.ts';
import {tracked} from './support/tmp.mjs';
import {setLedgerSeamsForTests} from '#test-seams';
// MEM-01 3B commit 8 (resident tier): these rows inject I/O faults into the counters' cold writes and read the written values. A stage-3A owner's resident arena is set here below one page, so every row
// keeps the physical path (packet files, descriptor pages and their checks) as at the parent; the resident tier and its
// spill have their own rows (entity-runtime-3b-r08-resident*.test.mjs).
setLedgerSeamsForTests({...(process.env.IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT==='1'?{denseAudit:true}:{}),residentRowBytes:1});

const temp=()=>{const d=fs.realpathSync(tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'seal-3b-r05-'))));fs.chmodSync(d,0o700);return d;};
const thrown=fn=>{try{fn();}catch(e){return e;}return undefined;};
const code=e=>e===undefined?undefined:[e.name,e.code,{...e.detail}];
const IO=['RecordStoreError','READ_UNAVAILABLE',{reason:'WORK_FILE_IO',token:'EIO'}];
const eio=()=>Object.assign(new Error('injected'),{code:'EIO'});
/** An eligible stage-3A ledger whose only work files are one counter table's. */
function sealed(limits){const l=new OwnerMemoryLedger({stage3A:true}),t=new CounterTier(temp(),l,limits);l.latchSealEligibility();return {l,t,claims:()=>t.workFiles()};}
function finish(o){const errors=[];for(const fn of [()=>o.l.sealPoint('CLOSE',o.claims),()=>o.t.close(),()=>o.l.close()]){const e=thrown(fn);if(e!==undefined)errors.push(e);}return {errors,disposition:o.l.closeOutcome().disposition,seal:o.l.sealOutcome().seal};}
/** The index's set: counts the calls per name; the n-th call (1-based) fails with a real EIO write of the current file. */
function failNthWrite(t,n){const real=t.backing.set.bind(t.backing),calls=new Map();let all=0;
  t.backing.set=function(k,v){calls.set(k,(calls.get(k)??0)+1);if(++all===n)t.backing.file.hooks.fault=op=>{if(op==='write')throw eio();};return real(k,v);};return calls;}
const reports=l=>[['workFileInputs',()=>l.workFileInputs()],['settledWorkFileValues',()=>l.settledWorkFileValues()],['classifiedAllocationSamples',()=>l.classifiedAllocationSamples()],['classifiedBacking',()=>l.classifiedBacking()],['snapshot',()=>l.snapshot()],['settle',()=>l.settle()]];

for(const kind of ['OPEN','CLOSE'])for(const variant of ['two-dirty','one-entry'])test('B7 '+kind+' '+variant+': the second deferred write fails IO in the seal point\'s settle; no token, no claims; IO is kept',()=>{
  // two tables on one owner: R holds an open iterator (finalized before CLOSE: its index compaction is a RETIRE), T the
  // deferred values
  const l=new OwnerMemoryLedger({stage3A:true}),r=new CounterTier(temp(),l),t=new CounterTier(temp(),l,variant==='one-entry'?{rows:1,units:COUNTER_UNITS}:undefined);
  l.latchSealEligibility();const o={l,t,claims:function*(){yield* r.workFiles();yield* t.workFiles();}};
  r.set('X',1);t.set('A',1);t.set('B',2);
  if(kind==='CLOSE')l.sealPoint('OPEN',o.claims);
  const it=r[Symbol.iterator]();it.next();for(let i=0;i<80;i++){r.delete('C');r.set('C',i);}
  let calls;
  if(variant==='two-dirty'){t.set('A',10);t.set('B',20);assert.equal(t.census().dirty,2);calls=failNthWrite(t,2);}
  else{calls=failNthWrite(t,2);t.set('B',20);assert.equal(t.get('A'),1,'A reloaded: B (dirty) written at its eviction');assert.equal(calls.get('B'),1);t.set('A',10);assert.equal(t.census().dirty,1);}
  const before=l.sealCensus();
  const e=thrown(()=>l.sealPoint(kind,o.claims));
  assert.deepEqual(code(e),IO,'IO primary');assert.equal(e.detail.position,undefined,'no position');assert.equal(t.failure.value,e);
  const after=l.sealCensus();
  assert.equal(after.phases[kind],before.phases[kind],'no '+kind+' token taken');assert.equal(after.closePassed,false);
  assert.equal(after.claimChecks,before.claimChecks,'no claims read');
  if(kind==='CLOSE')assert.equal(after.phases.RETIRE,before.phases.RETIRE+1,'the finalized iterator\'s compaction retired the old files first');
  else assert.equal(after.phases.RETIRE,before.phases.RETIRE,'OPEN finalizes no iterator');
  if(variant==='two-dirty'){assert.equal(calls.get('A'),1,'the first deferred value written once');assert.equal(t.backing.get('A'),'10');}
  for(const [name,fn] of [['size',()=>t.size],['get',()=>t.get('A')],['iterator',()=>[...t]],...reports(l)])assert.equal(thrown(fn),e,name+' rethrows the kept IO');
  if(kind==='CLOSE')assert.deepEqual(code(thrown(()=>it.next())),['RecordStoreError','READ_UNAVAILABLE',{reason:'FACTS_CLOSED'}],'the finalized iterator does not resume');
  const errors=[];for(const fn of [()=>l.sealPoint('CLOSE',o.claims),()=>r.close(),()=>t.close(),()=>l.close()]){const x=thrown(fn);if(x!==undefined)errors.push(x);}
  assert.deepEqual(errors,[]);assert.equal(l.sealOutcome().seal,'NOT_SEALED');assert.equal(l.closeOutcome().disposition,'FAILED');
  const c=l.sealCensus();assert.equal(c.active,0,'every file closed');assert.equal(c.registered,c.closedEmpty+c.closedSealed+c.closedUnverified);
});

test('ORDER: at CLOSE an open iterator is finalized (its compaction retires and creates files), the dirty value settled, then fresh claims: SEALED',()=>{
  const o=sealed(),t=o.t;t.set('A',1);t.set('B',2);o.l.sealPoint('OPEN',o.claims);
  t.set('B',7);assert.equal(t.census().dirty,1);
  const it=t[Symbol.iterator]();assert.deepEqual(it.next().value,['A',1]);assert.equal(t.census().dirty,0,'iteration settles first');
  for(let i=0;i<80;i++){t.delete('C');t.set('C',i);}
  t.set('B',8);assert.equal(t.backing.get('B'),'8','written through while an iterator is open');
  const filesBefore=[...t.workFiles()],c0=o.l.sealCensus();
  o.l.sealPoint('CLOSE',o.claims);
  const c1=o.l.sealCensus();
  assert.equal(c1.phases.RETIRE,c0.phases.RETIRE+1,'one RETIRE from the finalized iterator\'s compaction');
  assert.equal(c1.phases.CLOSE,1);assert.equal(c1.claimedFiles,[...t.workFiles()].length);
  assert.notDeepEqual([...t.workFiles()],filesBefore,'the CLOSE claims are the files after the compaction');
  assert.deepEqual(code(thrown(()=>it.next())),['RecordStoreError','READ_UNAVAILABLE',{reason:'FACTS_CLOSED'}],'a finalized iterator does not resume');
  assert.equal(t.backing.get('B'),'8');
  const r=finish(o);assert.deepEqual(r.errors,[]);assert.equal(r.seal,'SEALED');
});

test('REPORT: every report entry settles once, before reading, outside sampling; then the owner seals',()=>{
  const o=sealed(),t=o.t;t.set('A',1);o.l.sealPoint('OPEN',o.claims);
  let runs=o.l.settleCensus().runs;
  for(const [name,fn] of reports(o.l)){
    t.set('A',t.get('A')+1);assert.equal(t.census().dirty,1,name);const length=t.backing.file.length;
    fn();
    assert.equal(t.census().dirty,0,name+' settled');assert.ok(t.backing.file.length>length,name+': the value reached the index first');
    assert.equal(t.backing.get('A'),String(t.get('A')));
    const s=o.l.settleCensus();assert.equal(s.runs,runs+1,name+' settled once');assert.equal(s.refusals,0,name+': no nested settle');runs=s.runs;
  }
  const r=finish(o);assert.deepEqual(r.errors,[]);assert.equal(r.seal,'SEALED');
});

test('REPORT runtime: the stage-3A runtime\'s inventory and metrics settle the counts first',()=>{
  const l=new OwnerMemoryLedger({stage3A:true}),state=createOrdinaryReplayState(FORMAT2);installEntityRuntime(state,{memoryLedger:l,tempParent:temp()});const rt=entityRuntime(state);
  for(let i=0;i<6;i++){rt.index.begin();rt.index.set('ns','k'+i);rt.index.commit();}
  assert.ok(rt.index.counts.census().dirty>0,'deferred count values');assert.equal(l.settleCensus().participants,1);
  rt.secondaryAllocationInventory();assert.equal(rt.index.counts.census().dirty,0,'inventory settled');
  rt.index.begin();rt.index.set('ns','k6');rt.index.commit();assert.ok(rt.index.counts.census().dirty>0);
  rt.metrics();assert.equal(rt.index.counts.census().dirty,0,'metrics settled');assert.equal(l.settleCensus().refusals,0);
  rt.close();assert.equal(l.settleCensus().participants,0,'a closed table leaves the ledger');
  const off=new OwnerMemoryLedger(),s2=createOrdinaryReplayState(FORMAT2);installEntityRuntime(s2,{memoryLedger:off,tempParent:temp()});
  assert.equal(off.settleCensus().participants,0,'option-off: no participant (D7)');entityRuntime(s2).close();
});

test('NESTED: a provider that settles during a sample is refused and writes nothing; a settle inside a settle refuses; a kept IO is never replaced',()=>{
  const o=sealed(),t=o.t;t.set('A',1);t.set('A',2);
  let inner;o.l.register('probe',()=>{if(inner===undefined)inner=thrown(()=>o.l.settle());return [];});
  o.l.sample();
  assert.equal(inner?.message,'SOURCE_INDEX_MUTATION_DURING_READ');assert.equal(t.census().dirty,1,'nothing written inside the sample');
  assert.equal(o.l.settleCensus().refusals,1);assert.equal(t.failure,undefined,'a refused settle keeps nothing');
  // a settle started from inside a settle's own write
  const real=t.backing.set.bind(t.backing);let nested;t.backing.set=(k,v)=>{if(nested===undefined)nested=thrown(()=>o.l.settle());return real(k,v);};
  o.l.settle();assert.equal(nested?.message,'SOURCE_INDEX_MUTATION_DURING_READ');assert.equal(t.census().dirty,0);t.backing.set=real;
  // a kept IO: settle rethrows it, a refusal never replaces it
  t.set('A',3);t.backing.file.hooks.fault=op=>{if(op==='write')throw eio();};
  const io=thrown(()=>o.l.settle());assert.deepEqual(code(io),IO);
  inner=undefined;thrown(()=>o.l.sample());assert.equal(t.failure.value,io);assert.equal(thrown(()=>o.l.settle()),io);
  t.backing.file.hooks.fault=undefined;const r=finish(o);assert.equal(r.seal,'NOT_SEALED');
});

// ---- real held histories (as ledger-3a-close.test.mjs) ----
let tick=1000;const now=()=>++tick;
async function heldHistory(ordinary){
  const historyFile=path.join(temp(),'history.jsonl');
  const config={historyFile,owner:'owner',controller:'controller',now,witness:false,...(ordinary?{format:TRELLIS_FORMAT,[FORMAT1_TEST_TOOLING]:true,domain:{protocol:'irontrellis',version:'1',deploymentId:'own-case'}}:{domain:createLocalDomain()})};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key,...(ordinary?{readOnlyFormats:false,[FORMAT1_TEST_TOOLING]:true}:{})});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
function invalidAt(historyFile,k){
  const rows=fs.readFileSync(historyFile,'utf8').trim().split('\n').map(l=>JSON.parse(l));
  rows[k].event={...rows[k].event,data:{...rows[k].event.data,bogus:1}};let previous=rows[k-1].recordHash;
  for(let p=k;p<rows.length;p++){rows[p].previousHash=previous;rows[p].recordHash=recordHash(previous,rows[p].event,p);previous=rows[p].recordHash;}
  fs.writeFileSync(historyFile,rows.map(r=>JSON.stringify(r)).join('\n')+'\n');
}
function openFacts(historyFile,ledger){
  const fd=fs.openSync(historyFile,'r'),afd=fs.openSync(historyFile+'.anchors','r'),descriptors=()=>{fs.closeSync(fd);fs.closeSync(afd);};
  let o;try{o=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:historyFile+'.anchors'},pin:{bytes:fs.readFileSync(historyFile+'.head'),label:historyFile+'.head'}},witness:false},{workParent:temp(),...(ledger===undefined?{}:{memoryLedger:ledger})});}
  catch(error){descriptors();throw error;}
  return {o,close(){try{o.close();}finally{descriptors();}}};
}

test('OWNER: a real format-2 held history: OPEN and CLOSE settle the counts table, the memory report settles, SEALED; D7 ledgers register nothing',async()=>{
  const h=await heldHistory(false);
  const l=new OwnerMemoryLedger({stage3A:true}),f=openFacts(h,l);
  const open=l.settleCensus();assert.equal(open.participants,1,'one counts table');assert.ok(open.runs>=1,'OPEN settled');
  f.o.memory();const report=l.settleCensus();assert.ok(report.runs>open.runs,'the memory report settled');
  f.close();const end=l.settleCensus();assert.ok(end.runs>report.runs,'CLOSE settled');assert.equal(end.refusals,0);assert.equal(end.participants,0);
  l.close();assert.equal(l.sealOutcome().seal,'SEALED');
  const off=new OwnerMemoryLedger(),g=openFacts(h,off);g.o.memory();assert.deepEqual({...off.settleCensus()},{participants:0,runs:0,refusals:0});g.close();off.close();
});
