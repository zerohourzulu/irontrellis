// G4 controls for the default Core session and public history-facts adapter. MR-94 enabled bounded staging for
// these owners; MR-145 (f20) gives them a stage-3A ledger (the Stage 3A lifecycle and its counted registrations for
// event and companion providers are on). The staging-room polls and bounded writes affect the walk counts.
// Names are registered provider names without trailing ordinals, or the calling function and file for withProvider.
// IRONTRELLIS_TEST_PRINT_WALKS=1 prints counts in place of the literal comparison.
// f17 (MR-106, MR-123): BOUNDED, BOUNDED_DENSE, PLAIN and PLAIN_DENSE re-recorded once at f17-r2 (f14 and f17 together), plain
// and dense, on VM 5. Every provider name is walked as at f14; the counts moved because a verified root samples the ledger
// only at new frontier high-water marks (session: 1,053 -> 563 #streamRoot samples, so 490 fewer captures of every
// provider in dense mode) and its dirty table and fold cache move the storeTables version (session +5 walks plain).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {openHistoryFacts} from '../src/history-facts.ts';
import {openSessionLoadedReplay} from '../src/session-loaded-replay.ts';
import {recordHash} from '../src/hash.ts';
import {STORE_LINE_VERSIONS} from '../src/store.ts';
import {createLocalDomain,createLocalOwner,openLocalOwner} from '../src/owner.ts';
import {openHistoryStore} from '../src/store.ts';
import {loadOwnerKeyFile,ownerKeyPathFor} from '../src/signer.ts';
import {anchorHead,localAnchorLog,anchorsPathFor} from '../src/anchor.ts';
import {LEDGER} from '#test-seams';
import {tracked} from './support/tmp.mjs';

const here=path.dirname(fileURLToPath(import.meta.url)),root=path.resolve(here,'../../..');
const temp=()=>tracked(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'ledger-3a-walks-')));
const P=OwnerMemoryLedger.prototype,originals={register:P.register,withProvider:P.withProvider};
let walks;const ledgers=new Set();
const label=name=>String(typeof name==='symbol'?'temporary':name).replace(/:\d+$/,'');
const caller=()=>{const frame=(new Error().stack??'').split('\n')[3]??'';const m=frame.match(/at (?:(\S+) \()?(?:file:\/\/)?[^()]*\/([^/:()]+\.ts):\d+:\d+\)?/);return m?(m[1]??'(anonymous)')+' '+m[2]:frame.trim();};
const count=key=>{if(walks!==undefined)walks[key]=(walks[key]??0)+1;};
P.register=function(name,provider,line){ledgers.add(this);const key=label(name);return originals.register.call(this,name,function(){count(key);return provider();},line);};
P.withProvider=function(provider,operation,line){ledgers.add(this);const key='temporary '+caller();return originals.withProvider.call(this,function(){count(key);return provider();},operation,line);};
test.after(()=>{Object.assign(P,originals);});
function budgetHistory(){
  const events=JSON.parse(fs.readFileSync(path.join(root,'conformance/v2-regenerated/histories/budget-set-v2.json'),'utf8'));
  let previousHash=null;const file=path.join(temp(),'budget.jsonl');
  fs.writeFileSync(file,events.map((event,position)=>{const next=recordHash(previousHash,event,position);const row={version:STORE_LINE_VERSIONS['irontrellis-event/2'],previousHash,event,recordHash:next};previousHash=next;return JSON.stringify(row);}).join('\n')+'\n');
  return file;
}
let tick=1000;const now=()=>++tick;
// Fixed ids (UUID-shaped, so every line keeps the length a randomUUID gives it). SegmentedPositionTable.append
// (src/s1/foundation.ts) files each row under the first byte of sha256(event id) and opens a partition (one withScratch
// scope, two samples) the first time a byte is seen; with random ids two of the history's nine events share a byte in
// about 13% of runs, and those runs took two fewer samples (every unversioned provider walked 2 fewer times, eventTables
// once fewer). These ids give nine distinct bytes, the case the literal below was recorded in.
let idCount=0;const ids=()=>'00000000-0000-4000-8000-'+String(++idCount).padStart(12,'0');
/** A format-2 history with a signed anchor log and a pin (fresh keys each run, fixed ids; the walk counts do not depend on the keys). */
async function signedAnchorHistory(){
  const historyFile=path.join(temp(),'history.jsonl');
  const config={historyFile,owner:'owner',controller:'controller',now,ids,witness:false,domain:createLocalDomain()};
  const owner=await createLocalOwner(config);for(let i=0;i<5;i++)await owner.createAgent({id:'agent:'+i});await owner.flush();owner.close();
  const key=loadOwnerKeyFile(ownerKeyPathFor(historyFile)),store=openHistoryStore(historyFile,{signer:key});
  await anchorHead(store,key,localAnchorLog(anchorsPathFor(historyFile)),{id:'event:anchor:1',anchoredAt:now()});store.close();
  const again=openLocalOwner(config);await again.createAgent({id:'agent:after-anchor'});await again.flush();again.close();
  return historyFile;
}
let H;test.before(async()=>{H=await signedAnchorHistory();});
const sorted=o=>Object.fromEntries(Object.entries(o).sort(([a],[b])=>a<b?-1:a>b?1:0));
const SCENARIOS={
  session(file,ledger){const fd=fs.openSync(file,'r');try{const opened=openSessionLoadedReplay(fd,{...(ledger===undefined?{}:{memoryLedger:ledger}),storeOptions:{tempParent:temp()}});assert.equal(opened.kind,'SESSION');opened.replay.withRead(state=>state.head);opened.replay.close();}finally{fs.closeSync(fd);}},
  'adapter with anchors and pin'(){const h=H,fd=fs.openSync(h,'r'),afd=fs.openSync(h+'.anchors','r');try{const facts=openHistoryFacts({history:{fd,size:fs.fstatSync(fd).size},companions:{anchors:{fd:afd,size:fs.fstatSync(afd).size,label:h+'.anchors'},pin:{bytes:fs.readFileSync(h+'.head'),label:h+'.head'}},witness:false});facts.identity();facts.capacity();facts.memory();facts.close();}finally{fs.closeSync(fd);fs.closeSync(afd);}},
  'session, anchored history'(_file,ledger){const fd=fs.openSync(H,'r');try{const opened=openSessionLoadedReplay(fd,{...(ledger===undefined?{}:{memoryLedger:ledger}),storeOptions:{tempParent:temp()}});opened.replay.withRead(state=>state.head);opened.replay.close();}finally{fs.closeSync(fd);}},
};
// f20 (MR-145, the D7 reversal for library owners): the default owners now build a stage-3A ledger, so BOUNDED and
// BOUNDED_DENSE were re-recorded at f20 on VM 5 with IRONTRELLIS_TEST_PRINT_WALKS=1 (the dense table also with
// IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT=1; the Mac printed the same BOUNDED table). The stage-3A counted registrations are
// walked only when their counters move, so the per-capture walks (eventStaging, scanHistory, SourceIntentIndex.compact)
// fall; the adapter now runs the held event backing (the facts bridge's private bit takes effect on a stage-3A ledger) and
// the stage-3A canonical-order provider appears. PLAIN and PLAIN_DENSE (an explicit plain ledger) are unchanged.
// Before f20 (recorded on 3783f1b6): bounded staging with Stage 3A off.
// MR-147/MR-148: once a library open charges its native scratch to its own ledger (0f227c8c), the adapter's dense row was
// re-recorded once on VM 5 at e1ad67a0 (every capture of the adapter's open, now including the native scratch scopes, walks
// each provider: 2,673 -> 3,533 per provider). BOUNDED and both session rows were printed unchanged.
// Each owned ledger's recorded close disposition: the sessions are not latched (INELIGIBLE); the adapter latches at its
// format-2 route and closes ELIGIBLE.
const DISPOSITIONS={"session":["INELIGIBLE"],"adapter with anchors and pin":["ELIGIBLE"],"session, anchored history":["INELIGIBLE"]};
const BOUNDED={
 "session": {
  "anchors": 4,
  "canonicalOrder": 6,
  "dutySources": 4,
  "eventRows": 3,
  "eventStaging": 527,
  "eventTables": 168,
  "evidencePositions": 11,
  "factIndex": 4,
  "foreignCredentials": 4,
  "knownRoots": 4,
  "logicalCounts": 8,
  "logicalLookup": 7,
  "logicalOrder": 5,
  "logicalPending": 3,
  "logicalRows": 5,
  "obligationSources": 4,
  "packedItemGenerations": 4,
  "plannedPositionConstruction": 5,
  "projectionHeads": 4,
  "referenceMetadata": 5,
  "selector": 3,
  "shadowHashes": 3,
  "slabPool": 12,
  "storeBodies": 5,
  "storeTables": 13,
  "temporary": 37,
  "temporary #streamRoot compact-record-store.ts": 3719,
  "temporary (anonymous) selector-index.ts": 6,
  "undoRows": 4
 },
 "adapter with anchors and pin": {
  "anchors": 11,
  "canonicalOrder": 8,
  "dutySources": 6,
  "eventRows": 6,
  "eventStaging": 23,
  "eventTables": 16,
  "evidencePositions": 22,
  "factIndex": 6,
  "foreignCredentials": 6,
  "heldCompanionBytes": 7,
  "inspectAnchor": 13,
  "inspectMetadata": 18,
  "knownRoots": 6,
  "logicalCounts": 11,
  "logicalLookup": 7,
  "logicalOrder": 8,
  "logicalPending": 5,
  "logicalRows": 9,
  "obligationSources": 6,
  "packedItemGenerations": 6,
  "plannedPositionConstruction": 9,
  "projectionHeads": 6,
  "referenceMetadata": 11,
  "selector": 6,
  "shadowHashes": 5,
  "slabPool": 14,
  "storeBodies": 7,
  "storeTables": 11,
  "temporary": 68,
  "temporary #streamRoot compact-record-store.ts": 291,
  "undoRows": 6
 },
 "session, anchored history": {
  "anchors": 6,
  "canonicalOrder": 6,
  "dutySources": 4,
  "eventRows": 3,
  "eventStaging": 21,
  "eventTables": 13,
  "evidencePositions": 11,
  "factIndex": 4,
  "foreignCredentials": 4,
  "knownRoots": 4,
  "logicalCounts": 6,
  "logicalLookup": 5,
  "logicalOrder": 5,
  "logicalPending": 3,
  "logicalRows": 5,
  "obligationSources": 4,
  "packedItemGenerations": 4,
  "plannedPositionConstruction": 5,
  "projectionHeads": 4,
  "referenceMetadata": 5,
  "selector": 3,
  "shadowHashes": 3,
  "slabPool": 13,
  "storeBodies": 5,
  "storeTables": 7,
  "temporary": 38,
  "temporary #streamRoot compact-record-store.ts": 147,
  "undoRows": 4
 }
};
// IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT=1 walks every provider at each capture.
const BOUNDED_DENSE={
 "session": {
  "anchors": 32567,
  "canonicalOrder": 32567,
  "dutySources": 32567,
  "eventRows": 32567,
  "eventStaging": 32567,
  "eventTables": 32567,
  "evidencePositions": 32567,
  "factIndex": 32567,
  "foreignCredentials": 32567,
  "knownRoots": 32567,
  "logicalCounts": 32567,
  "logicalLookup": 32567,
  "logicalOrder": 32567,
  "logicalPending": 32567,
  "logicalRows": 32567,
  "obligationSources": 32567,
  "packedItemGenerations": 32567,
  "plannedPositionConstruction": 32582,
  "projectionHeads": 32567,
  "referenceMetadata": 32567,
  "selector": 32567,
  "shadowHashes": 32567,
  "slabPool": 32555,
  "storeBodies": 32567,
  "storeTables": 32567,
  "temporary": 516878,
  "temporary #streamRoot compact-record-store.ts": 3719,
  "temporary (anonymous) selector-index.ts": 6,
  "undoRows": 32567
 },
 "adapter with anchors and pin": {
  "anchors": 3533,
  "canonicalOrder": 3533,
  "dutySources": 3533,
  "eventRows": 3533,
  "eventStaging": 3533,
  "eventTables": 3533,
  "evidencePositions": 3533,
  "factIndex": 3533,
  "foreignCredentials": 3533,
  "heldCompanionBytes": 3634,
  "inspectAnchor": 3833,
  "inspectMetadata": 4039,
  "knownRoots": 3533,
  "logicalCounts": 3533,
  "logicalLookup": 3533,
  "logicalOrder": 3533,
  "logicalPending": 3533,
  "logicalRows": 3533,
  "obligationSources": 3533,
  "packedItemGenerations": 3533,
  "plannedPositionConstruction": 3578,
  "projectionHeads": 3533,
  "referenceMetadata": 3533,
  "selector": 3533,
  "shadowHashes": 3533,
  "slabPool": 3629,
  "storeBodies": 3533,
  "storeTables": 3533,
  "temporary": 55299,
  "temporary #streamRoot compact-record-store.ts": 291,
  "undoRows": 3533
 },
 "session, anchored history": {
  "anchors": 2205,
  "canonicalOrder": 2205,
  "dutySources": 2205,
  "eventRows": 2205,
  "eventStaging": 2205,
  "eventTables": 2205,
  "evidencePositions": 2205,
  "factIndex": 2205,
  "foreignCredentials": 2205,
  "knownRoots": 2205,
  "logicalCounts": 2205,
  "logicalLookup": 2205,
  "logicalOrder": 2205,
  "logicalPending": 2205,
  "logicalRows": 2205,
  "obligationSources": 2205,
  "packedItemGenerations": 2205,
  "plannedPositionConstruction": 2220,
  "projectionHeads": 2205,
  "referenceMetadata": 2205,
  "selector": 2205,
  "shadowHashes": 2205,
  "slabPool": 2193,
  "storeBodies": 2205,
  "storeTables": 2205,
  "temporary": 34658,
  "temporary #streamRoot compact-record-store.ts": 147,
  "undoRows": 2205
 }
};
for(const [name,run] of Object.entries(SCENARIOS))
test('G4 default-owner walks ('+name+'): a Stage 3A ledger (MR-145)',t=>{
  const file=budgetHistory();
  walks={};
  ledgers.clear();
  let got;
  try {
    run(file);
    got=sorted(walks);
  } finally {
    walks=undefined;
  }
  assert.ok(ledgers.size>0,'at least one owner ledger was observed');
  const dispositions=[...ledgers].map(ledger=>{
    assert.equal(ledger.boundedStaging,true);
    assert.equal(ledger.stage3A,true,'MR-145: the default owner builds a stage-3A ledger');
    return ledger.closeOutcome().disposition;
  });
  assert.ok(got.slabPool>0,'the bounded scratch pool was walked');
  if(process.env.IRONTRELLIS_TEST_PRINT_WALKS==='1'){
    t.diagnostic('WALKS '+JSON.stringify([name,got,dispositions]));
    return;
  }
  assert.deepEqual(dispositions,DISPOSITIONS[name],'each owned ledger closed with its recorded stage-3A disposition');
  assert.deepEqual(got,(LEDGER.denseAudit===true?BOUNDED_DENSE:BOUNDED)[name]);
});
// MR-128 (Fable r34 f14 review): the plain ledger is no longer built by any product caller, but it still exists for
// callers that pass one explicitly. This case pins its walks: an explicit OwnerMemoryLedger with neither stage3A nor
// boundedStaging, passed to both session scenarios. The caller owns an explicit ledger, so the replay never closes it
// (the test closes it afterwards, outside the counted window). Recorded with IRONTRELLIS_TEST_PRINT_WALKS=1 and equal at
// 477e4e0c, 8553bb0f (before f14) and cec5c6b4 (f14): f14 changed no walk of a plain ledger.
const PLAIN={
 "session": {
  "anchors": 3,
  "dutySources": 3,
  "eventRows": 3,
  "eventStaging": 35913,
  "eventTables": 168,
  "evidencePositions": 2,
  "factIndex": 3,
  "foreignCredentials": 3,
  "knownRoots": 3,
  "logicalCounts": 6,
  "logicalLookup": 12,
  "logicalOrder": 6,
  "logicalPending": 530,
  "logicalRows": 4,
  "obligationSources": 3,
  "packedItemGenerations": 3,
  "plannedPositionConstruction": 4,
  "projectionHeads": 3,
  "referenceMetadata": 4,
  "selector": 3,
  "shadowHashes": 2,
  "storeBodies": 4,
  "storeTables": 11,
  "temporary #streamRoot compact-record-store.ts": 563,
  "temporary (anonymous) selector-index.ts": 21,
  "temporary SourceIntentIndex.compact source-intent-index.ts": 795,
  "temporary scanHistory foundation.ts": 35341,
  "undoRows": 3
 },
 "session, anchored history": {
  "anchors": 4,
  "dutySources": 3,
  "eventRows": 3,
  "eventStaging": 1845,
  "eventTables": 13,
  "evidencePositions": 2,
  "factIndex": 3,
  "foreignCredentials": 3,
  "knownRoots": 3,
  "logicalCounts": 4,
  "logicalLookup": 4,
  "logicalOrder": 4,
  "logicalPending": 24,
  "logicalRows": 4,
  "obligationSources": 3,
  "packedItemGenerations": 3,
  "plannedPositionConstruction": 4,
  "projectionHeads": 3,
  "referenceMetadata": 4,
  "selector": 3,
  "shadowHashes": 2,
  "storeBodies": 4,
  "storeTables": 5,
  "temporary #streamRoot compact-record-store.ts": 27,
  "temporary SourceIntentIndex.compact source-intent-index.ts": 36,
  "temporary scanHistory foundation.ts": 1809,
  "undoRows": 3
 }
};
// IRONTRELLIS_TEST_LEDGER_DENSE_AUDIT=1 walks every provider at each capture.
const PLAIN_DENSE={
 "session": {
  "anchors": 35913,
  "dutySources": 35913,
  "eventRows": 35913,
  "eventStaging": 35913,
  "eventTables": 35913,
  "evidencePositions": 35913,
  "factIndex": 35913,
  "foreignCredentials": 35913,
  "knownRoots": 35913,
  "logicalCounts": 35913,
  "logicalLookup": 35913,
  "logicalOrder": 35913,
  "logicalPending": 35913,
  "logicalRows": 35913,
  "obligationSources": 35913,
  "packedItemGenerations": 35913,
  "plannedPositionConstruction": 35919,
  "projectionHeads": 35913,
  "referenceMetadata": 35913,
  "selector": 35913,
  "shadowHashes": 35913,
  "storeBodies": 35913,
  "storeTables": 35913,
  "temporary #streamRoot compact-record-store.ts": 563,
  "temporary (anonymous) selector-index.ts": 21,
  "temporary SourceIntentIndex.compact source-intent-index.ts": 795,
  "temporary scanHistory foundation.ts": 35341,
  "undoRows": 35913
 },
 "session, anchored history": {
  "anchors": 1845,
  "dutySources": 1845,
  "eventRows": 1845,
  "eventStaging": 1845,
  "eventTables": 1845,
  "evidencePositions": 1845,
  "factIndex": 1845,
  "foreignCredentials": 1845,
  "knownRoots": 1845,
  "logicalCounts": 1845,
  "logicalLookup": 1845,
  "logicalOrder": 1845,
  "logicalPending": 1845,
  "logicalRows": 1845,
  "obligationSources": 1845,
  "packedItemGenerations": 1845,
  "plannedPositionConstruction": 1851,
  "projectionHeads": 1845,
  "referenceMetadata": 1845,
  "selector": 1845,
  "shadowHashes": 1845,
  "storeBodies": 1845,
  "storeTables": 1845,
  "temporary #streamRoot compact-record-store.ts": 27,
  "temporary SourceIntentIndex.compact source-intent-index.ts": 36,
  "temporary scanHistory foundation.ts": 1809,
  "undoRows": 1845
 }
};
for(const name of ['session','session, anchored history'])
test('G4 explicit plain ledger walks ('+name+'): f14 leaves the plain path unchanged',t=>{
  const file=budgetHistory();
  walks={};
  ledgers.clear();
  const explicit=new OwnerMemoryLedger();
  let got;
  try {
    SCENARIOS[name](file,explicit);
    got=sorted(walks);
  } finally {
    walks=undefined;
  }
  assert.deepEqual([...ledgers],[explicit],'only the explicit ledger was observed');
  assert.notEqual(explicit.boundedStaging,true,'plain: no bounded staging (the property does not exist before f14)');
  assert.equal(explicit.stage3A,false);
  assert.equal(explicit.closeOutcome().disposition,'UNRECORDED');
  explicit.close();
  if(process.env.IRONTRELLIS_TEST_PRINT_WALKS==='1'){
    t.diagnostic('WALKS '+JSON.stringify([name,got]));
    return;
  }
  assert.deepEqual(got,(LEDGER.denseAudit===true?PLAIN_DENSE:PLAIN)[name]);
});
