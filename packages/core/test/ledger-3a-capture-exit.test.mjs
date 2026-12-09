// MEM-01 Stage 3A, commit "whole-capture exit, dense comparison and counters" (Builder's coding agent, 18 Nov 2026).
// 3A note 01, R08 (DESIGN-06 3A para 2; PSEUDOCODE-06 A2 capture; TESTS-06 A2), with ruling D7 / note question 4: the
//   exit runs only on stage-3A ledgers (the private option of the three commands; since MR-145, f20, also the default
//   ledgers of sessions and the public adapter, which therefore take the exit too).
// A capture skips every reader only when every registered provider is counted, the snapshot has exactly one record per
//   registration, and the last completed capture's stamp matches the registration epoch, the global epoch and its
//   generation; never inside another capture. Dense mode replaces the exit by the full capture plus a comparison of every
//   reader, identity, count, length, line and the totals (OWNER_LEDGER_AUDIT_MISMATCH). The M5 counters are a test seam
//   (LEDGER.onCapture(site, fast)); in dense mode "fast" counts the exit decisions, each checked by a full capture.
// The independent oracle: at EVERY sample the ledger's tracked bytes and buffer count equal a fresh enumeration of every
//   registered and temporary provider.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {BackingVersion,backingEpoch,backingEpochGeneration} from '../src/backing-version.ts';
import {dedicatedBuffer} from '../src/staging-buffer.ts';
import {openHeldHistoryFacts} from '../src/history-facts-held-owner.ts';
import {openHistoryFacts} from '../src/history-facts.ts';
import {openSessionLoadedReplay} from '../src/session-loaded-replay.ts';
import {IndexedEventBacking} from '../src/indexed-event-backing.ts';
import {replayHeldWithCombinedOwner} from '../src/replay-held-combined-owner.ts';
import {EngineError} from '../src/errors.ts';
import {recordHash} from '../src/hash.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {LEDGER,setLedgerSeamsForTests,setBackingEpochForTests} from '#test-seams';
import {tracked} from './support/tmp.mjs';
import {createRelayFixture} from './support/relay-fixture.mjs';
import {projectRecordReadFacts,captureRecordReadSelector} from '../src/record-read-facts.ts';

const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-exit-')));
/** Builds under the given ledger seams (merged over the run-wide ones), then restores them. */
function withSeams(values,make){const saved={...LEDGER};setLedgerSeamsForTests({...saved,...values});try{return make();}finally{setLedgerSeamsForTests(saved);}}
/** A ledger that counts its captures (M5 seam) by site and phase, and checks every sample against a fresh enumeration. */
class Exact extends OwnerMemoryLedger{
  live=new Map();temps=[];scans=0;samples=0;mismatches=[];counts={};
  static make(options={},seams={}){let l;const count=(site,fast)=>l.count(site,fast);l=withSeams({...seams,onCapture:count},()=>new Exact(options));return l;}
  count(site,fast){const key=(this.scans>0?'replay ':'other ')+site+(fast?' fast':' full');this.counts[key]=(this.counts[key]??0)+1;}
  total(fast,phase){let n=0;for(const [k,v] of Object.entries(this.counts))if(k.endsWith(fast?' fast':' full')&&(phase===undefined||k.startsWith(phase+' ')))n+=v;return n;}
  register(name,provider,line='unclassified'){const out=super.register(name,provider,line);this.live.set(name,{provider,line});return out;}
  withProvider(provider,op,line='unclassified'){const t={provider,line};this.temps.push(t);try{return super.withProvider(provider,op,line);}finally{this.temps.splice(this.temps.indexOf(t),1);}}
  withCountedProvider(p,v,op,line){const before=new Set(this.live.keys());this.scans++;try{return super.withCountedProvider(p,v,op,line);}finally{this.scans--;for(const k of [...this.live.keys()])if(typeof k==='symbol'&&k.description==='counted query'&&!before.has(k))this.live.delete(k);}}
  // A permanent operand registered inside a counted scan outlives the scan.
  // Mirror its explicit close just as we mirror withProvider's return.
  operandSlot(name,initial) {
    const before = new Set(this.live.keys()), slot = super.operandSlot(name,initial);
    const keys = [...this.live.keys()].filter(key => !before.has(key));
    assert.equal(keys.length,1);
    const close = slot.close;
    slot.close = () => { close(); this.live.delete(keys[0]); };
    return slot;
  }
  fresh(){const seen=new Set();let bytes=0;for(const {provider} of [...this.live.values(),...this.temps])for(const v of provider())if(!seen.has(v.buffer)){seen.add(v.buffer);bytes+=v.buffer.byteLength;}return {bytes,count:seen.size};}
  sample(){const r=super.sample();this.samples++;const f=this.fresh();if(r.trackedOwnedBackingBytes!==f.bytes||r.trackedOwnedBackingCount!==f.count)this.mismatches.push('sample '+this.samples+': ledger '+r.trackedOwnedBackingBytes+'/'+r.trackedOwnedBackingCount+' fresh '+f.bytes+'/'+f.count);return r;}
}

// ---- Fixtures ----
let tick=1000;const now=()=>++tick;
async function signedAnchorHistory(){
  const historyFile=path.join(temp(),'history.jsonl');
  const config={historyFile,owner:'owner',controller:'controller',now,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
function openFacts(historyFile,ledger){
  const fd=fs.openSync(historyFile,'r'),afd=fs.openSync(historyFile+'.anchors','r'),descriptors=()=>{fs.closeSync(fd);fs.closeSync(afd);};
  let o;try{o=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:historyFile+'.anchors'},pin:{bytes:fs.readFileSync(historyFile+'.head'),label:historyFile+'.head'}},witness:false},{workParent:temp(),...(ledger===undefined?{}:{memoryLedger:ledger})});}
  catch(error){descriptors();throw error;}
  return {o,close(){try{o.close();}finally{descriptors();}}};
}
function heldRun(l){const f=openFacts(H,l);try{f.o.identity();f.o.capacity();f.o.dutySummary();f.o.memoryInputs();}finally{f.close();}l.close();}
function budgetHistory(){
  const events=JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories/budget-set-v2.json'),'utf8'));
  let previousHash=null;const file=path.join(temp(),'budget.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  return {file,events};
}
function budgetRun(l){const {file}=budgetHistory(),fd=fs.openSync(file,'r');try{const r=replayHeldWithCombinedOwner(fd,{memoryLedger:l,plannedRoots:[0],storeOptions:{tempParent:temp()}});try{r.withRead(()=>{});r.memoryInputs();l.snapshot();}finally{r.recordView?.close();}}finally{fs.closeSync(fd);}}
let H;test.before(async()=>{H=await signedAnchorHistory();});
/** A small stage-3A ledger with two counted providers. */
function small(seams={},options={stage3A:true}){const l=Exact.make(options,seams),a=[dedicatedBuffer(16)],b=[dedicatedBuffer(32)],va=new BackingVersion(),vb=new BackingVersion();l.registerCounted('a',()=>a,()=>va.value,'tables');l.registerCounted('b',()=>b,()=>vb.value,'buffers');return {l,a,b,va,vb};}

// ---- A2: both paths on real replays, against the independent enumeration ----
test('A2 capture exit (blind-10 signed-anchor fixture): a stage-3A held format-2 replay takes both the exit and the full capture during the replay itself; every sample equals a fresh enumeration',t=>{
  const l=Exact.make({stage3A:true},{denseAudit:false});heldRun(l);
  t.diagnostic('signed-anchor fixture, samples '+l.samples+', captures '+JSON.stringify(l.counts));
  assert.ok(l.total(true,'replay')>0,'the exit is taken during the replay: '+JSON.stringify(l.counts));
  assert.ok(l.total(false,'replay')>0,'full captures happen during the replay too');
  assert.deepEqual(l.mismatches,[]);assert.equal(l.closeOutcome().disposition,'ELIGIBLE');
});
test('A2 capture exit: the budget conformance history through the combined replay on a stage-3A ledger: both paths during the replay; every sample exact',t=>{
  const l=Exact.make({stage3A:true},{denseAudit:false});budgetRun(l);
  t.diagnostic('budget-set-v2, samples '+l.samples+', captures '+JSON.stringify(l.counts));
  assert.ok(l.total(true,'replay')>0&&l.total(false,'replay')>0,JSON.stringify(l.counts));assert.deepEqual(l.mismatches,[]);
});
test('A2 dense mode: every exit decision on the held replay is checked by a full capture and the comparison; no OWNER_LEDGER_AUDIT_MISMATCH; samples exact',t=>{
  const l=Exact.make({stage3A:true},{denseAudit:true});heldRun(l);
  t.diagnostic('dense, captures '+JSON.stringify(l.counts));
  assert.ok(l.total(true,'replay')>0,'exit decisions were checked');assert.deepEqual(l.mismatches,[]);assert.equal(l.closeOutcome().disposition,'ELIGIBLE');
});

// ---- What disables the exit ----
test('A2 an uncounted reader disables the exit: a plain versioned provider (no epoch move), or a reader-less one, on a stage-3A ledger',()=>{
  for(const kind of ['versioned','reader-less']){
    const {l,a}=small({denseAudit:false});l.sample();l.sample();const before=l.total(true);assert.ok(before>=1,'the exit is taken with only counted providers');
    let raw=0;const c=[dedicatedBuffer(8)];if(kind==='versioned')l.registerVersioned('plain',()=>c,()=>raw,'tables');else l.register('plain',()=>c,'tables');
    for(let i=0;i<5;i++)l.sample();c.push(dedicatedBuffer(8));raw++;l.sample();l.sample();
    assert.equal(l.total(true),before,kind+': no exit while it is registered');assert.deepEqual(l.mismatches,[],kind);
    assert.equal(l.sample().trackedOwnedBackingBytes,16+32+16,kind+': its change was seen (no epoch moved)');void a;
  }
});
test('A2 an uncounted reader on the real held route: a plain versioned provider registered first keeps every capture full',()=>{
  const l=Exact.make({stage3A:true},{denseAudit:false});let raw=0;const c=[dedicatedBuffer(8)];l.registerVersioned('plain',()=>c,()=>raw,'tables');heldRun(l);
  assert.equal(l.total(true),0,JSON.stringify(l.counts));assert.ok(l.total(false,'replay')>100);assert.deepEqual(l.mismatches,[]);
});

// ---- Suppressed real mover; staged leaf released on close ----
test('A2 a suppressed real mover (eventStaging\'s counter): the exit in plain mode returns a stale sample, dense mode refuses with OWNER_LEDGER_AUDIT_MISMATCH; unsuppressed, staging and close are exact',()=>{
  const {events}=budgetHistory();
  const setup=(dense)=>{const l=Exact.make({stage3A:true},{denseAudit:dense}),b=new IndexedEventBacking(temp(),()=>{},l);b.bindReplayMetadata();const leaves=b.bindCanonicalLeaves();
    l.registerCounted('eventTables',()=>b.privateTableBuffers(),()=>b.table.memoryBackingVersion,'tables');l.registerCounted('eventStaging',()=>b.privateStagingBuffers(),()=>b.stagingVersion.value,'staging');l.sample();
    const h=recordHash(null,events[0],0);b.append(events[0]);b.registerHash(h);b.registerPosition(events[0].id,0);l.sample();l.sample();return {l,b,leaves};};
  {const {l,b,leaves}=setup(false);leaves.stage(0,Buffer.alloc(32,1));l.sample();const fast=l.total(true);l.sample();b.close();l.sample();l.sample();
   assert.ok(l.total(true)>fast,'the exit is taken around staging and close');assert.deepEqual(l.mismatches,[],'healthy: staged leaf in and out exactly');}
  {const {l,b,leaves}=setup(false);b.stagingVersion.bump=()=>{};const fast=l.total(true);leaves.stage(0,Buffer.alloc(32,1));
   assert.ok(l.total(true)>fast,'the stage sample took the exit');assert.ok(l.mismatches.length>=1,'plain: the skipped leaf is missing from the sample');b.close();}
  {const {b,leaves}=setup(true);b.stagingVersion.bump=()=>{};
   assert.throws(()=>leaves.stage(0,Buffer.alloc(32,1)),e=>e instanceof Error&&e.message==='OWNER_LEDGER_AUDIT_MISMATCH'&&!(e instanceof EngineError));b.close();}
});

// ---- Faults ----
// The fault points: 300 (this row's first point) and 310 (where commit 5 moved it) and 220 and 418..436, which at 654d2aa9 fell
// inside an entity frame port (the frame then reported ENTITY_BACKING_FAILED around the fault). Every point must give the
// same answer, so no point is chosen because it misses a frame port. 3B commit 12: canonical membership left the logical
// index on stage-3A owners, so this replay takes fewer samples (392 or 394; it was 440); 418 and 436 no longer exist.
// The sample numbering varies between runs (the last frame-port window starts at 334 or 336), so a fixed point can stop
// testing a port without anyone noticing. Each point therefore states where it must fire, and the row checks it from the call
// stack at the fault (insidePort, below) and fails if the point is not there: 220, 300 and 310 outside every frame port;
// 206, 246 and 338 inside one (inside in 20 of 20 probe runs at the commit that chose them; receipts c14-repin/fault-points).
// MEM-01 3C (C2): the held event backing takes no line scratch scope per append, so this replay takes fewer samples (374 or
// 376; it was 392 or 394) and the windows moved. The points were chosen again, in the same windows at the same offsets, from
// 20 probe runs (receipts 3c-c2-receipts/fault-points): 208, 286 and 296 outside every frame port; 194, 232 and 321 inside
// one (the fifth, sixth and seventh port windows, as before).
// Choose the first sample inside or after each of three actual frame-port windows.
test('A2 SAMPLE_FAULT during three held replay frame ports and three intervening gaps: primary by identity, no position, F and all registrations released',()=>{
  const limit=Error.stackTraceLimit;Error.stackTraceLimit=Infinity;
  try{for(const inPort of [false,true])for(const at of [5,6,7]){
    const SAMPLE_FAULT=Error('SAMPLE_FAULT');
    class Faulty extends Exact {
      windows=0;inside=false;fired=false;stack='';
      sample(){
        if(this.scans>0&&!this.fired){
          const stack=Error().stack, inside=insidePort(stack);
          if(inside&&!this.inside)this.windows++;
          this.inside=inside;
          if(this.windows===at&&inside===inPort){this.fired=true;this.stack=stack;throw SAMPLE_FAULT;}
        }
        return super.sample();
      }
    }
    let l;l=withSeams({denseAudit:false,onCapture:(s,f)=>l.count(s,f)},()=>new Faulty({stage3A:true}));
    let caught;try{openFacts(H,l).close();}catch(error){caught=error;}
    assert.ok(l.fired,'sample '+at+': the replay took that many samples');
    assert.equal(insidePort(l.stack),inPort,'sample '+at+': precondition: the fault must fire '+(inPort?'inside':'outside')+' an entity frame port; it did not (the sample numbering moved: choose the point again from the probe)');
    assert.ok(caught===SAMPLE_FAULT&&!Object.hasOwn(caught,'detail'),'sample '+at+': primary is the sample fault, got '+(caught?.name)+' '+(caught?.code??caught?.message));
    assert.ok(l.total(true,'replay')>0,'the exit was in use before the fault');
    assert.equal(l.snapshot().temporaryProvidersActive,0);assert.equal(l.workFileInputs().activeFileInstances,0,'every work file released');
    l.close();assert.notEqual(l.closeOutcome().disposition,'ELIGIBLE');assert.equal(l.closeOutcome().disposition,'INELIGIBLE','the replay failed before the format-2 route was established');
  }}finally{Error.stackTraceLimit=limit;}
});
// A sample fault inside a wrapper that translates failures. The fault point is found, not fixed: the first replay sample whose
// call stack is inside the entity frame's port (a backing call the frame makes: hydrate, stage, begin, commit), once through
// the compact record store's get (its translation of an unparsable body) and once not. Before the fix the frame's port
// reported ENTITY_BACKING_FAILED around the fault, and the record store's get replaced it by WORK_FILE_MISMATCH.
function insidePort(stack){return /at (?:EntityFrame\.)?#port \([^)]*entity-frame\.ts/.test(stack);}
function viaRecordGet(stack){return /at CompactRecordStore\.get \([^)]*compact-record-store\.ts/.test(stack);}
test('A2 SAMPLE_FAULT inside an entity frame port during the held replay, with and without the record store\'s get under it: the fault is the primary by identity, not a frame or record-store error',()=>{
  const limit=Error.stackTraceLimit;Error.stackTraceLimit=Infinity;
  try{
    for(const through of [false,true]){
      const SAMPLE_FAULT=Error('SAMPLE_FAULT');
      class Faulty extends Exact{fired=undefined;sample(){if(this.scans>0&&this.fired===undefined){const stack=Error().stack;if(insidePort(stack)&&viaRecordGet(stack)===through){this.fired=stack;throw SAMPLE_FAULT;}}return super.sample();}}
      let l;l=withSeams({denseAudit:false,onCapture:(s,f)=>l.count(s,f)},()=>new Faulty({stage3A:true}));
      let caught;try{openFacts(H,l).close();}catch(error){caught=error;}
      assert.ok(l.fired!==undefined,'through get '+through+': a replay sample was taken inside a frame port');
      assert.ok(caught===SAMPLE_FAULT,'through get '+through+': primary is the sample fault, got '+(caught?.name)+' '+(caught?.code??caught?.message)+(caught?.detail?.reason?' '+caught.detail.reason:''));
      assert.equal(Object.hasOwn(caught,'detail'),false);
      assert.equal(l.snapshot().temporaryProvidersActive,0);assert.equal(l.workFileInputs().activeFileInstances,0,'every work file released');
      l.close();assert.equal(l.closeOutcome().disposition,'INELIGIBLE');
    }
  }finally{Error.stackTraceLimit=limit;}
});
test('A2 an entity frame port rethrows a backing failure as it is (hydrate, stage, begin, commit, discard) and is poisoned after it',async()=>{
  const {EntityFrame}=await import('../src/entity-frame.ts');
  const FAULT=Error('BACKING_FAULT');
  const make=(fail)=>{const hydrator={hydrate:key=>{if(fail==='hydrate')throw FAULT;return key==='present'?{value:{key},bodyBytes:4}:undefined;}};
    const backing={beginEvent:()=>{if(fail==='begin')throw FAULT;},stage:()=>{if(fail==='stage')throw FAULT;return 4;},commitEvent:()=>{if(fail==='commit')throw FAULT;},discardEvent:()=>{if(fail==='discard')throw FAULT;}};
    return new EntityFrame(hydrator,backing);};
  const poisoned=e=>e?.name==='EntityFrameError'&&e.code==='ENTITY_FRAME_POISONED';
  {const f=make('hydrate');f.beginEvent();assert.throws(()=>f.get('present'),e=>e===FAULT,'hydrate');assert.throws(()=>f.get('present'),poisoned);}
  {const f=make('stage');f.beginEvent();f.set('k',{},4);assert.throws(()=>f.commitEvent(),e=>e===FAULT,'stage');assert.throws(()=>f.beginEvent(),poisoned);}
  {const f=make('begin');assert.throws(()=>f.beginEvent(),e=>e===FAULT,'begin');assert.throws(()=>f.beginEvent(),poisoned);}
  {const f=make('commit');f.beginEvent();assert.throws(()=>f.commitEvent(),e=>e===FAULT,'commit');assert.throws(()=>f.beginEvent(),poisoned);}
  {const f=make('discard');f.beginEvent();assert.throws(()=>f.discardEvent(),e=>e===FAULT,'discard');assert.throws(()=>f.beginEvent(),poisoned);}
});
// Option off (ruling D7; DESIGN-06:9 keeps the public error mapping). A record store failure that is not a ledger failure,
// inside an entity frame port of a replay with no stage-3A ledger (the held route with a plain ledger, and the session path),
// reaches the caller as itself. For the store's check failure that is READ_UNAVAILABLE / WORK_FILE_MISMATCH, an EngineError the
// CLIs map by its code: `irontrellis` prints "error: READ_UNAVAILABLE — The history, its key file or its pinned head cannot be
// read." (exit 1), and irontrellis-mcp-ops prints {"status":"REFUSED","reason":"READ_UNAVAILABLE","detail":"READ_UNAVAILABLE:
// WORK_FILE_MISMATCH"} (exit 2): the code main 742019c prints for a history it cannot read during a replay. A failure that is
// not an EngineError also stays itself. A port that wraps the failure (EntityFrameError ENTITY_BACKING_FAILED, not an
// EngineError: "error: FAILED — ENTITY_BACKING_FAILED" and {"status":"REFUSED","reason":"ENTITY_BACKING_FAILED"}) is red.
test('OPTION-OFF backing failure: a record store failure inside an entity frame port, with no stage-3A ledger (held route, session path), reaches the caller as itself: READ_UNAVAILABLE / WORK_FILE_MISMATCH, not ENTITY_BACKING_FAILED',async()=>{
  const {CompactRecordStore,RecordStoreError}=await import('../src/s1/compact-record-store.ts');
  const real=CompactRecordStore.prototype.get,limit=Error.stackTraceLimit;Error.stackTraceLimit=Infinity;
  const routes={
    held:()=>{openFacts(H).close();},
    session:()=>{const fd=fs.openSync(H,'r');try{const opened=openSessionLoadedReplay(fd,{storeOptions:{tempParent:temp()}});try{opened.replay.withRead(state=>state.head);}finally{opened.replay.close();}}finally{fs.closeSync(fd);}},
  };
  const faults={store:()=>new RecordStoreError('WORK_FILE_MISMATCH'),plain:()=>Object.assign(Error('EIO: i/o error, read'),{code:'EIO'})};
  try{
    for(const [route,run] of Object.entries(routes))for(const [kind,make] of Object.entries(faults)){
      const FAULT=make();let fired;
      CompactRecordStore.prototype.get=function(...args){if(fired===undefined){const stack=Error().stack;if(insidePort(stack)){fired=stack;throw FAULT;}}return real.apply(this,args);};
      let caught;try{run();}catch(error){caught=error;}finally{CompactRecordStore.prototype.get=real;}
      const at=route+' '+kind;
      assert.ok(fired!==undefined,at+': a record store get ran inside a frame port');
      assert.ok(caught===FAULT,at+': the caller gets the store failure itself, got '+(caught?.name)+' '+(caught?.code??caught?.message));
      if(kind==='store')assert.deepEqual({engine:caught instanceof EngineError,code:caught.code,message:caught.message,detail:caught.detail},{engine:true,code:'READ_UNAVAILABLE',message:'WORK_FILE_MISMATCH',detail:{reason:'WORK_FILE_MISMATCH'}},at);
      else assert.deepEqual({engine:caught instanceof EngineError,code:caught.code},{engine:false,code:'EIO'},at);
    }
  }finally{CompactRecordStore.prototype.get=real;Error.stackTraceLimit=limit;}
});
// recordReads counts each row's output and then samples the ledger; that sample ran inside the row capture's translation to
// READ_UNAVAILABLE / FACTS_UNAVAILABLE, so a failed sample was reported as unavailable facts.
test('A2 SAMPLE_FAULT at the output-accounting sample of a held recordReads row: the fault is the primary by identity, not READ_UNAVAILABLE',()=>{
  const SAMPLE_FAULT=Error('SAMPLE_FAULT'),selectors=[{operationId:'intent:none',packedItem:null}];
  class Faulty extends Exact{armed=false;go=false;fired=false;observeHistoricalOutput(...args){if(this.go)this.armed=true;return super.observeHistoricalOutput(...args);}
    sample(){if(this.armed){this.armed=false;this.go=false;this.fired=true;throw SAMPLE_FAULT;}return super.sample();}}
  {const l=Exact.make({stage3A:true},{denseAudit:false});const f=openFacts(H,l);try{assert.equal(f.o.recordReads(selectors).rows.length,1,'control: one row');}finally{f.close();}l.close();}
  let l;l=withSeams({denseAudit:false,onCapture:(s,f)=>l.count(s,f)},()=>new Faulty({stage3A:true}));const f=openFacts(H,l);
  try{l.go=true;assert.throws(()=>f.o.recordReads(selectors),e=>e===SAMPLE_FAULT,'primary');assert.ok(l.fired);}
  finally{try{f.close();}catch{}try{l.close();}catch{}}
});
// The record-read projection hides its own extraction errors behind READ_UNAVAILABLE / FACTS_UNAVAILABLE (a public refusal
// that does not expose how extraction failed). A failure of the memory ledger during it (a sample taken while a state read
// hydrates a record) is not an extraction error: the held owner's recordReads rethrows it as the primary error. The fixture is a relay history with one admitted
// operation, read through a stage-3A held owner bound to its attempt storage, so the projection's reads hydrate records.
async function relayHeld(t,ledger){
  const f=await createRelayFixture(t),seeded=await f.seedPending('ledger-read'),file=f.local.historyFile,fd=fs.openSync(file,'r');
  let o;try{o=openHeldHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{pin:{bytes:fs.readFileSync(file+'.head'),label:file+'.head'}},witness:false,storageBinding:f.storageBinding},{workParent:temp(),memoryLedger:ledger});}
  catch(error){fs.closeSync(fd);throw error;}
  return {f,o,selectors:[{operationId:seeded.intentId,packedItem:null}],close(){try{o.close();}finally{fs.closeSync(fd);}}};
}
test('A2 SAMPLE_FAULT inside the record-read projection (a held recordReads row whose state read hydrates a record): the fault is the primary by identity, not READ_UNAVAILABLE',async t=>{
  const limit=Error.stackTraceLimit;Error.stackTraceLimit=Infinity;
  try{
    {const l=Exact.make({stage3A:true},{denseAudit:false}),c=await relayHeld(t,l);try{const rows=c.o.recordReads(c.selectors).rows;assert.equal(rows.length,1);assert.equal(rows[0].operation.intentId,c.selectors[0].operationId,'control: the admitted operation is read');}finally{c.close();}l.close();}
    const SAMPLE_FAULT=Error('SAMPLE_FAULT');
    class Faulty extends Exact{armed=false;fired=false;sample(){if(this.armed&&!this.fired&&/at projectRecordReadFacts \(/.test(Error().stack)){this.fired=true;throw SAMPLE_FAULT;}return super.sample();}}
    let l;l=withSeams({denseAudit:false,onCapture:(s,x)=>l.count(s,x)},()=>new Faulty({stage3A:true}));const c=await relayHeld(t,l);
    try{l.armed=true;let caught;try{c.o.recordReads(c.selectors);}catch(error){caught=error;}
      assert.ok(l.fired,'a sample was taken inside the projection');
      assert.ok(caught===SAMPLE_FAULT,'primary is the sample fault, got '+(caught?.name)+' '+(caught?.code??caught?.message)+(caught?.detail?.reason?' '+caught.detail.reason:''));}
    finally{try{c.close();}catch{}try{l.close();}catch{}}
  }finally{Error.stackTraceLimit=limit;}
});
// The ledger keeps its first 64 failures and always the latest one, so a record read whose mark is taken after more than 64
// earlier ledger failures still finds the failure recorded since its mark (before, the lookup past the 64th was empty and the
// projection's READ_UNAVAILABLE / FACTS_UNAVAILABLE replaced the ledger failure).
test('A2 SAMPLE_FAULT inside the record-read projection after 70 earlier ledger failures (handled): the fault is still the primary by identity; every mark below the count finds a failure',async t=>{
  const limit=Error.stackTraceLimit;Error.stackTraceLimit=Infinity;
  try{
    const SAMPLE_FAULT=Error('SAMPLE_FAULT'),EARLIER=Error('EARLIER_SAMPLE_FAULT');
    class Faulty extends Exact{earlier=false;armed=false;fired=false;sample(){if(this.earlier){this.earlier=false;throw EARLIER;}if(this.armed&&!this.fired&&/at projectRecordReadFacts \(/.test(Error().stack)){this.fired=true;throw SAMPLE_FAULT;}return super.sample();}}
    let l;l=withSeams({denseAudit:false,onCapture:(s,x)=>l.count(s,x)},()=>new Faulty({stage3A:true}));const c=await relayHeld(t,l);
    try{
      const before=l.failureMark();
      for(let i=0;i<70;i++){l.earlier=true;assert.throws(()=>l.withScratch('',[],()=>{}),e=>e===EARLIER);}
      assert.equal(l.failureMark(),before+70,'each handled sample failure is counted');assert.ok(l.failureMark()>=65);
      l.armed=true;let caught;try{c.o.recordReads(c.selectors);}catch(error){caught=error;}
      assert.ok(l.fired,'a sample was taken inside the projection');
      assert.ok(caught===SAMPLE_FAULT,'primary is the sample fault, got '+(caught?.name)+' '+(caught?.code??caught?.message)+(caught?.detail?.reason?' '+caught.detail.reason:''));
      const count=l.failureMark();for(let mark=0;mark<count;mark++)assert.notEqual(l.failureSince(mark),undefined,'mark '+mark+' of '+count);
      assert.equal(l.failureSince(count-1).value,SAMPLE_FAULT,'the latest failure');assert.equal(l.failureSince(count),undefined,'none at the count');
    }finally{try{c.close();}catch{}try{l.close();}catch{}}
  }finally{Error.stackTraceLimit=limit;}
});
test('A2 contrast: an ordinary failure inside the record-read projection is still hidden (READ_UNAVAILABLE / FACTS_UNAVAILABLE): on the held route, with a ledger failure handled before the read; and in the projection itself, also when its message looks like a ledger failure',async t=>{
  const limit=Error.stackTraceLimit;Error.stackTraceLimit=Infinity;
  try{
    // Held route: a non-ledger failure at a record read inside the projection (thrown by the read's scratch scope, not by a
    // sample), after a ledger sample failed and was handled before the read began.
    const READ_FAULT=Error('OWNER_LEDGER_READ_FAULT'),EARLIER=Error('SAMPLE_FAULT');
    class Faulty extends Exact{armed=false;earlier=false;fired=false;
      sample(){if(this.earlier){this.earlier=false;throw EARLIER;}return super.sample();}
      withScratch(...args){if(this.armed&&!this.fired&&/at projectRecordReadFacts \(/.test(Error().stack)){this.fired=true;throw READ_FAULT;}return super.withScratch(...args);}}
    let l;l=withSeams({denseAudit:false,onCapture:(s,x)=>l.count(s,x)},()=>new Faulty({stage3A:true}));const c=await relayHeld(t,l);
    try{
      l.earlier=true;assert.throws(()=>l.withScratch('',[],()=>{}),e=>e===EARLIER,'a ledger failure before the read, handled');
      l.armed=true;let caught;try{c.o.recordReads(c.selectors);}catch(error){caught=error;}
      assert.ok(l.fired,'the read failed inside the projection');
      assert.ok(caught!==READ_FAULT&&caught!==EARLIER&&caught?.code==='READ_UNAVAILABLE'&&caught.detail?.reason==='FACTS_UNAVAILABLE','hidden as before, got '+(caught?.name)+' '+(caught?.code??caught?.message));
    }finally{try{c.close();}catch{}try{l.close();}catch{}}
  }finally{Error.stackTraceLimit=limit;}
  // The projection itself (no ledger): unchanged.
  const f=await createRelayFixture(t),seeded=await f.seedPending('extraction'),state=f.state(),selector=captureRecordReadSelector({operationId:seeded.intentId,packedItem:null});
  assert.equal(projectRecordReadFacts(state,undefined,f.storageBinding,selector).intentId,seeded.intentId,'control');
  for(const message of ['EXTRACTION_FAULT','OWNER_LEDGER_AUDIT_MISMATCH']){
    const thrown=Error(message),bad=Object.create(state,{intentAdmissions:{value:{get(){throw thrown;},get size(){throw thrown;}}}});
    assert.throws(()=>projectRecordReadFacts(bad,undefined,f.storageBinding,selector),e=>e!==thrown&&e?.code==='READ_UNAVAILABLE'&&e.detail?.reason==='FACTS_UNAVAILABLE'&&!JSON.stringify(e.detail).includes(message),message);
  }
});
// A work file's release runs its seal check (a RETIRE sweep, which samples the ledger) inside its close; the close translated
// every failure to a store I/O error (WORK_FILE_IO, the fault only kept as its cause), so a failed sample read as failed I/O.
test('A2 SAMPLE_FAULT inside a work file\'s release check while the combined replay closes (budget history): the fault itself is the close\'s component error, not WORK_FILE_IO',()=>{
  const limit=Error.stackTraceLimit;Error.stackTraceLimit=Infinity;
  try{
    const SAMPLE_FAULT=Error('SAMPLE_FAULT');
    class Faulty extends Exact{fired=false;sample(){if(!this.fired&&/at WorkFile\.close \([^)]*work-file\.ts/.test(Error().stack)&&/at EntityRuntime\.close /.test(Error().stack)){this.fired=true;throw SAMPLE_FAULT;}return super.sample();}}
    let l;l=withSeams({denseAudit:false,onCapture:(s,f)=>l.count(s,f)},()=>new Faulty({stage3A:true}));
    let caught;try{budgetRun(l);}catch(error){caught=error;}
    assert.ok(l.fired,'a sample was taken inside a work file\'s close');
    assert.ok(caught instanceof AggregateError&&caught.message==='ENTITY_CLOSE_FAILED','the runtime close keeps its component errors in order: '+caught);
    const first=caught.errors[0];
    assert.ok(first===SAMPLE_FAULT,'the first component error is the sample fault itself, got '+(first?.name)+' '+(first?.code??first?.message)+(first?.detail?.reason?' '+first.detail.reason:''));
    try{l.close();}catch{}
  }finally{Error.stackTraceLimit=limit;}
});
test('A2 SAMPLE_FAULT at the scan scope\'s entry or exit sample: primary; afterwards no temporary reader or counted key remains (the exit resumes, and a plain provider still disables it)',()=>{
  const {file}=budgetHistory();
  for(const at of ['entry','exit']){
    const SAMPLE_FAULT=Error('SAMPLE_FAULT');
    class Faulty extends Exact{armed=false;withCountedProvider(p,v,op,line){if(at==='entry')this.armed=true;return super.withCountedProvider(p,v,()=>{const r=op();if(at==='exit')this.armed=true;return r;},line);}
      sample(){if(this.armed){this.armed=false;throw SAMPLE_FAULT;}return super.sample();}}
    let l;l=withSeams({denseAudit:false,onCapture:(s,f)=>l.count(s,f)},()=>new Faulty({stage3A:true}));const keep=[dedicatedBuffer(8)];l.registerCounted('keep',()=>keep,()=>0,'tables');
    const fd=fs.openSync(file,'r');try{assert.throws(()=>replayHeldWithCombinedOwner(fd,{memoryLedger:l,plannedRoots:[0],storeOptions:{tempParent:temp()}}),e=>e===SAMPLE_FAULT);}finally{fs.closeSync(fd);}
    l.counts={};l.sample();l.sample();assert.ok(l.total(true)>=1,at+': the exit resumes once the temporary is gone: '+JSON.stringify(l.counts));
    const c=[dedicatedBuffer(8)];l.register('plain',()=>c,'tables');l.counts={};l.sample();l.sample();assert.equal(l.total(true),0,at+': a plain provider still disables it (no stale counted key)');
    assert.deepEqual(l.mismatches,[]);
  }
});

// ---- Stable frames, nesting, rollover, failed captures ----
test('A2 stable frames: a dynamic counted provider keeps the frame open-ended; without one, the frame\'s exit validation still refuses a change (OWNER_LEDGER_STABLE_BACKING_CHANGED)',()=>{
  const {l,a,va}=small({denseAudit:false});l.sample();l.sample();
  assert.equal(l.withStableBacking(()=>l.sample().trackedOwnedBackingBytes),48);
  assert.throws(()=>l.withStableBacking(()=>{a.push(dedicatedBuffer(4));va.bump();}),e=>e instanceof Error&&e.message==='OWNER_LEDGER_STABLE_BACKING_CHANGED');
  assert.ok(l.counts['other stableEntry fast']>=1,'a frame entry took the exit');assert.ok(l.counts['other stableExit full']>=1,'the changed frame\'s exit validation ran in full');
  const d=small({denseAudit:false}),dyn=[dedicatedBuffer(8)],dv=new BackingVersion();d.l.registerCounted('dyn',()=>dyn,()=>dv.value,'buffers',true);d.l.sample();d.l.sample();
  assert.equal(d.l.withStableBacking(()=>{dyn.push(dedicatedBuffer(8));dv.bump();return d.l.sample().trackedOwnedBackingBytes;}),16+32+16,'dynamic: no frame, the change is sampled');
  assert.deepEqual(l.mismatches,[]);assert.deepEqual(d.l.mismatches,[]);
});
test('A2 a nested capture (a provider that samples during its enumeration) takes the full route; every sample stays exact',()=>{
  const {l,a,va}=small({denseAudit:false});let nest=true;const n=[dedicatedBuffer(8)],nv=new BackingVersion();
  l.registerCounted('nesting',function*(){if(nest){nest=false;l.sample();}yield*n;},()=>nv.value,'tables');l.counts={};l.sample();
  assert.ok((l.counts['other sample full']??0)>=2&&!l.counts['other sample fast'],'the outer and the nested capture both ran in full: '+JSON.stringify(l.counts));
  l.sample();assert.ok(l.counts['other sample fast']>=1,'the next capture may take the exit');a.push(dedicatedBuffer(4));va.bump();l.sample();l.sample();
  const fast=l.counts['other sample fast'];nest=true;l.counts['other sample full']=0;l.audit();
  assert.equal(l.counts['other sample fast'],fast,'a capture nested in an audit never takes the exit, even with the stamp unchanged');assert.equal(l.counts['other sample full'],1);assert.deepEqual(l.mismatches,[]);
});
test('A2 generation rollover: an epoch equal to the stamp under a new generation takes the full capture and sees the change',()=>{
  const {l,a,va}=small({denseAudit:false});setBackingEpochForTests(5);l.sample();l.sample();const fast=l.total(true);assert.ok(fast>=1);
  a.push(dedicatedBuffer(4));va.bump();setBackingEpochForTests(Number.MAX_SAFE_INTEGER);const g=backingEpochGeneration();new BackingVersion().bump();assert.equal(backingEpochGeneration(),g+1);setBackingEpochForTests(5);assert.equal(backingEpoch(),5);
  l.counts={};const r=l.sample();assert.equal(l.total(true),0,'no exit across a generation change');assert.equal(r.trackedOwnedBackingBytes,16+4+32);assert.deepEqual(l.mismatches,[]);
});
test('A2 a failed capture cannot set the completed stamp: after a provider throws during a capture, the next capture is full',()=>{
  const {l}=small({denseAudit:false});let fail=false;const f=[dedicatedBuffer(8)],fv=new BackingVersion();
  l.registerCounted('fails',function*(){if(fail){fail=false;throw Error('READER_FAULT');}yield*f;},()=>fv.value,'tables');l.sample();l.sample();assert.ok(l.total(true)>=1);
  fv.bump();fail=true;assert.throws(()=>l.sample(),e=>e.message==='READER_FAULT');l.counts={};l.sample();
  assert.equal(l.total(true),0,'the failed capture left no completed stamp');assert.equal(l.total(false),1);l.sample();assert.equal(l.total(true),1);assert.deepEqual(l.mismatches,[]);
});

// ---- Scope (ruling D7): only stage-3A ledgers take the exit ----
test('G4 scope: option-off ledgers never take the exit (the held route with a plain ledger); nor a stage-3A ledger with step d off',()=>{
  const plain=Exact.make({},{denseAudit:false});heldRun(plain);assert.equal(plain.total(true),0,'option off');assert.ok(plain.total(false)>100,'its captures were counted (option off: the scan is today\'s plain temporary)');assert.deepEqual(plain.mismatches,[]);
  const off=Exact.make({stage3A:true},{denseAudit:false,steps:{d:false}});heldRun(off);assert.equal(off.total(true),0,'step d off');
});
// MR-145 (f20, the D7 reversal for library owners): the public Core adapter and the session path now build stage-3A
// ledgers (step d on), so they may take the exit. Until f20 this was part of the row above (fast 0: today's capture).
test('G4 scope (MR-145): the public Core adapter and the session path run stage-3A ledgers and take the exit',()=>{
  const seen={fast:0,full:0};const count=(_s,fast)=>{seen[fast?'fast':'full']++;};
  withSeams({onCapture:count},()=>{
    const fd=fs.openSync(H,'r'),afd=fs.openSync(H+'.anchors','r');
    try{const facts=openHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:H+'.anchors'},pin:{bytes:fs.readFileSync(H+'.head'),label:H+'.head'}},witness:false});facts.identity();facts.capacity();facts.memory();facts.close();}finally{fs.closeSync(fd);fs.closeSync(afd);}
    const sfd=fs.openSync(H,'r');try{const opened=openSessionLoadedReplay(sfd,{storeOptions:{tempParent:temp()}});opened.replay.withRead(state=>state.head);opened.replay.close();}finally{fs.closeSync(sfd);}
  });
  if(process.env.IRONTRELLIS_TEST_PRINT_EXITS==='1')console.log('EXITS '+JSON.stringify(seen));
  // MR-147: floors, not presence (on the Mac: fast 3,553 and full 1,429 at 21cdd5b3; fast 4,000 and full 1,854 once the
  // library open charges its native scratch).
  assert.ok(seen.full>100&&seen.fast>100,'MR-145: more than 100 full captures and more than 100 exits: '+JSON.stringify(seen));
});
