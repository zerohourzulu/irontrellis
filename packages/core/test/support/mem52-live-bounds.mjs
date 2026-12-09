// Post-commit inventory for a bounded format-2 owner. Counts and allocated bytes are separate.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {EVENT_TYPE_CODES} from '../../src/types.ts';
import {MAX_STATE_RECORDS} from '../../src/capacity.ts';
import {createOrdinaryReplayState} from '../../src/state.ts';
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';
import {entityRuntime,installEntityRuntime} from '../../src/entity-runtime.ts';
import {agentLifecycleEvidence,createEvidenceContext,markExportEvidenceState} from '../../src/authority-evidence.ts';
import {packedItemFacts} from '../../src/packed-item-facts.ts';
import {canonicalRecordText} from '../../src/state-records.ts';
import {applyEvent} from '../../src/replay.ts';

const [file,control] = process.argv.slice(2);
const table = JSON.parse(readFileSync(new URL('./mem52-event-index-bounds.json',import.meta.url)));
assert.deepEqual(table.rows.map(row => [row.type,row.code]), [...EVENT_TYPE_CODES]);
const families = new Map(table.rows.map(row => [row.type,row]));
const maximum = {authorities:256, periods:16, budgets:16, twiceKeys:32, batches:16, lapsedOutcome:1, matched:1};
const categories = {anchor:'anchors',budgetPeriod:'budgetPeriods',dutySource:'dutySources',factPair:'admissionFacts',
  foreign:'foreign',obligationSource:'obligationSources',recordRefs:'outcomeReferences'};
function credits(row) {
  const result = {logical:0, evidence:2*Object.values(row.evidencePerOriginPerContext).reduce((a,b)=>a+b,0),
    packedGenerations:row.packedGenerationPerOrigin};
  for (const [name,term] of Object.entries(row.direct)) {
    // Recovered membership moves an existing open relay. The RELAY_INTENT_RECORDED
    // credit already covers one live membership across the two namespaces.
    if (name==='logical/relayRecovered') { assert.equal(term,'recovered'); continue; }
    if (name==='nestedFacts') continue; // payload, not a registered index entry
    const field = name.startsWith('logical/') ? 'logical' : categories[name.split('/')[0]];
    const n = typeof term==='number' ? term : maximum[term];
    assert.ok(field && Number.isSafeInteger(n),'unknown owner or parameter '+name);
    result[field]=(result[field]??0)+n;
  }
  // stageRecord clears the role's previous latest-tenure selector before replacement.
  if (row.type==='ROLE_CREATED') result.logical++;
  return result;
}
const sum = values => values.reduce((a,b)=>a+b,0);
function totalCredit(c) {return sum(Object.values(c))+2*c.logical;} // lookup, order, and up to one count per member
const capsByType = Object.fromEntries(table.rows.map(r=>[r.type,totalCredit(credits(r))]));
const maxPerEvent = Math.max(...Object.values(capsByType));
const historyBytes = readFileSync(file);
const events = file.endsWith('.jsonl') ? historyBytes.toString().trimEnd().split('\n').map(s=>JSON.parse(s).event) : JSON.parse(historyBytes);
const residentKinds = new Set(['authority','budget','ownerKeyEpoch','witnessBinding','witnessPolicy',
  'storageGeneration','storageSlot','recordRetention','genesis','historyVersion']);
if (control==='--omit-genesis-population') residentKinds.delete('genesis');
const ordinary = createOrdinaryReplayState('irontrellis-event/2');
const ledger = new OwnerMemoryLedger({stage3A:true});
const state = installEntityRuntime(createOrdinaryReplayState('irontrellis-event/2'),{
  memoryLedger:ledger,bodyBudgetBytes:0,entityCacheBudgetBytes:0,eventCacheEntries:1,plannedRootsOnly:true
});
const runtime = entityRuntime(state);
const totals={logical:0,evidence:0,packedGenerations:0};
const samples=[];
const swaps=[];
function census(phase) {
  const r=state.stateRecords.size, n=state.events.length;
  const inventory=runtime.secondaryAllocationInventory();
  let evidence=0;
  for (const row of inventory.rows) {
    if (row.owner.startsWith('evidence:')) { evidence+=row.entries; continue; }
    let cap;
    if (row.owner==='canonicalOrder') cap=control==='--omit-canonical'?0:r;
    else if (['logicalLookup','logicalOrder','logicalCounts'].includes(row.owner)) cap=totals.logical;
    else if (row.owner==='logicalPending') cap=0;
    else { assert.ok(Object.values(categories).includes(row.owner)||row.owner==='packedGenerations','unknown owner '+row.owner); cap=totals[row.owner]??0; }
    assert.ok(row.entries<=cap, row.owner+' observed '+row.entries+' > '+cap);
  }
  assert.ok(evidence<=(control==='--omit-evidence'?0:totals.evidence),'evidence credit exceeded');
  const x=inventory.totals.entries, limit=r+totalCredit(totals);
  assert.ok(x<=limit && limit<=r+maxPerEvent*n && n<=r && r<=MAX_STATE_RECORDS);
  let population=0;
  for(const entry of ordinary.stateRecords.values()) {
    if(residentKinds.has(entry.kind)) population+=Buffer.byteLength(canonicalRecordText(entry.record));
  }
  assert.equal(ledger.residentPopulationBodyBytes(),population,'resident population input');
  const frame=runtime.frame.counts();
  assert.equal(frame.hydratedBodyBytes,0,'zero-budget retained entity bodies');
  assert.equal(frame.pinnedBodyBytes,0,'pins after commit or read frame');
  const bytes=ledger.classifiedAllocationSamples();
  assert.equal(bytes.bufferAndTextBounds.staging,0,'staging after commit or read frame');
  samples.push({population,retainedEntityBodyBytes:frame.hydratedBodyBytes,pinnedPeak:frame.pinnedBodyBytesPeak,
    currentD:bytes.bufferAndTextBounds,peakD:bytes.bufferAndTextPeaks,phase,n,r,x,limit,evidence,indexBytes:inventory.totals.indexBytes,descriptorBytes:inventory.totals.descriptorBytes});
}
function stores(owner) {return [...owner.workFileBackings()];}
function capture(indices) {
  const buffers=new Set(), files=new Set();
  for(const index of indices) {
    for(const view of index.privateMemoryBuffers()) buffers.add(view.buffer);
    for(const file of index.workFiles()) files.add(file);
  }
  return {entries:sum(indices.map(index=>index.size)),stores:indices.length,backings:buffers.size,
    bytes:sum([...buffers].map(b=>b.byteLength)),workFiles:files.size};
}
function observeSwap(kind,retiring,getOld,getNew,replace) {
  const original=retiring.close;
  let atClose;
  retiring.close=function(...args) {
    const old=getOld(),fresh=getNew();
    assert.ok(old.length>0 && fresh.length>0 && old.every(x=>!fresh.includes(x)),'distinct old and successor');
    atClose={old:capture(old),successor:capture(fresh),together:capture([...old,...fresh])};
    if(control==='--successor-only')assert.equal(atClose.successor.entries,atClose.together.entries,'overlap count');
    return original.apply(this,args);
  };
  try {replace();} finally {delete retiring.close;}
  assert.ok(atClose && atClose.old.entries>0 && atClose.successor.entries===0,'populated old and empty successor');
  assert.ok(atClose.together.workFiles>atClose.old.workFiles,'successor file ownership at swap');
  swaps.push({kind,atClose,after:capture(getNew())});
}
try {
  for (const e of events) {
    assert.ok(applyEvent(ordinary,e).ok);
    const verdict=applyEvent(state,e);
    assert.ok(verdict.ok,JSON.stringify(verdict.ok?null:verdict));
    for(const [key,n] of Object.entries(credits(families.get(e.type)))) totals[key]=(totals[key]??0)+n;
    census('commit');
  }
  runtime.read(()=>{
    for (const slot of state.storageSlots.keys()) packedItemFacts(state,slot,{finalPosition:events.length-1});
    createEvidenceContext(state);
  });
  census('head queries');
  runtime.read(()=>{
    const ctx=createEvidenceContext(state);
    if (file.endsWith('/boundary.json')) {
      const top=runtime.evidencePositions;
      const full = samples.at(-1).evidence;
      assert.equal(full,41,'complete signed boundary context');
      if (control==='--child-reset') {
        const child=top.children[1];
        const oldStore=child.store;
        observeSwap('binding-selector reset',oldStore,()=>[oldStore],()=>[child.store],()=>ctx.bindingPositions.clear());
      } else {
        if (control==='--deplete-child') ctx.bindingPositions.clear();
        observeSwap('root context replacement',top,()=>stores(top),()=>stores(runtime.evidencePositions),()=>{
          markExportEvidenceState(state);
          agentLifecycleEvidence(createEvidenceContext(state),'bea');
        });
        const swap=swaps.at(-1);
        assert.equal(swap.atClose.old.entries,full,'root must retire complete pre-swap context');
        assert.equal(swap.after.entries,full,'successor must rebuild the complete context');
      }
    }
  });
  if (swaps.length) census('after replacement');
} finally {runtime.close();}
console.log(JSON.stringify({file,sha256:createHash('sha256').update(historyBytes).digest('hex'),maxPerEvent,
  maxAtRecordLimit:(maxPerEvent+1)*MAX_STATE_RECORDS,capsByType,samples,swaps},null,2));
