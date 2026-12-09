// Run once per history/variant with scripts/with-test-seams.mjs. The output directory is a fresh receipt.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync, openSync, closeSync, unlinkSync} from 'node:fs';
import {basename, join} from 'node:path';
import {installM16, observeDutyQuery} from './mem52-m16-observer.mjs';
import {readReport} from './mem52-read-observer.mjs';

const [folder, output, variant = 'valid', control = 'none', mode = 'full'] = process.argv.slice(2);
assert.ok(['none','walk','foreign'].includes(control));
assert.ok(['full','counts'].includes(mode));
const fixture = basename(folder), rows = [];
installM16(control, row => rows.push(row), mode);
const {applyEvent} = await import('../../src/replay.ts');
const {createOrdinaryReplayState} = await import('../../src/state.ts');
const {canonicalRecordText, recordKey} = await import('../../src/state-records.ts');
const {openCombinedReplaySession} = await import('../../src/combined-replay-session.ts');
const {createHistoryFactsQueries} = await import('../../src/history-facts-queries.ts');
const {HELD_EVENT_SOURCE} = await import('../../src/replay-held-combined-owner.ts');
const {entityRuntime} = await import('../../src/entity-runtime.ts');
const {OwnerMemoryLedger} = await import('../../src/owner-memory-ledger.ts');
const {capacityOf} = await import('../../src/capacity.ts');
const {projectRecordReadFacts} = await import('../../src/record-read-facts.ts');
const {summarizeDutiesInReads} = await import('../../src/history-facts-duty-summary.ts');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const load = name => readFileSync(join(folder,name));
const manifest = fixture === 'F-per-call' ? JSON.parse(load('inventory.json'))[fixture] : JSON.parse(load('manifest.json'));
let file = join(folder, 'history.jsonl'), bytes = readFileSync(file);
assert.equal(digest(bytes), manifest.files?.['history.jsonl'] ?? manifest.inputs?.['history.jsonl'] ?? manifest.sha256);
const replacement = variant === 'valid' ? undefined : manifest.variants.find(v => v.file === variant);
if (variant !== 'valid') {
  assert.ok(replacement);
  const line = load(variant);
  assert.equal(digest(line), manifest.files[variant]);
  assert.equal(bytes[replacement.replaceFromByte-1],10);
  bytes = Buffer.concat([bytes.subarray(0,replacement.replaceFromByte),line]);
  file = join(output, 'variant.jsonl');
  writeFileSync(file, bytes, {flag:'wx'});
}
const events = bytes.toString().trimEnd().split('\n').map(s => JSON.parse(s).event);
const ordinary = createOrdinaryReplayState('irontrellis-event/2');
const findings = [], namedByEvent = new Map();
function check(clause, condition, details) {
  if (!condition) findings.push({clause, ...details});
}
// Pre-application ordinary canonical bodies supply the exception's upper bound.
// Numeric positions in unrelated records, and positions after this prefix, earn no credit.
function dutyPositions(dutyId) {
  const body = (kind,id) => ordinary.stateRecords.get(recordKey(kind,id))?.record;
  const duty = body('duty',dutyId);
  if (!duty) return [];
  const source = duty.record.sourceIntentId, intent = body('intent',source);
  assert.ok(intent);
  const positions = [duty.position,duty.policy?.position,intent.declarationPosition,
    intent.admissionPosition,intent.consumptionPosition,
    ...[...duty.assignments,...duty.reviews,...duty.dispositions,...intent.outcomes,...intent.observations].map(x=>x.position)];
  for (const entry of ordinary.stateRecords.values()) {
    if (entry.kind === 'receipt' && entry.record.intentId === source) positions.push(entry.record.position);
  }
  return [...new Set(positions.filter(Number.isSafeInteger))].sort((a,b)=>a-b);
}
let ordinaryVerdict;
const accepted = state => ({status:'accepted', head:state.head, root:state.stateRoots.at(-1), records:state.stateRecords.size});
for (const [position,event] of events.entries()) {
  if (event.data.dutyId !== undefined) namedByEvent.set(position, {id:event.data.dutyId, positions:dutyPositions(event.data.dutyId)});
  const result = applyEvent(ordinary,event);
  if (!result.ok) {
    ordinaryVerdict={status:'refused',position,code:result.code,reason:result.reason};
    break;
  }
}
ordinaryVerdict ??= accepted(ordinary);
const expected = replacement ? {status:'refused',position:replacement.position,code:replacement.code,reason:replacement.reason} :
  {status:'accepted',head:manifest.expected.head,root:manifest.expected.root,records:manifest.expected.records};
assert.deepEqual(ordinaryVerdict, expected);
const storeOptions = {bodyBudgetBytes:0,entityCacheBudgetBytes:0,eventCacheEntries:1};
const ledger = new OwnerMemoryLedger({stage3A:true});
const fd = openSync(file,'r');
let session, boundedVerdict, totals, population, duties, capacity, recordReads;
try {
  try {
    const opened = openCombinedReplaySession(fd,{memoryLedger:ledger,[HELD_EVENT_SOURCE]:true,
      plannedRoots:[events.length-1],storeOptions});
    assert.equal(opened.kind,'FORMAT2');
    session = opened.session;
    // Capture before projecting answers, which may reread and hydrate further.
    totals = session.withRead(state => {
      const runtime=entityRuntime(state);
      return {eventRereads:runtime.eventPayloads.metrics().eventRereads,entityHydrations:runtime.hydrationCalls};
    });
    boundedVerdict = session.withRead(accepted);
  } catch (e) {
    if (e.code !== 'INVALID_HISTORY' || !Number.isSafeInteger(e.detail?.position)) throw e;
    const {position,code}=e.detail, prefix='history rejected at position '+position+': '+code+' (';
    assert.ok(e.message.startsWith(prefix) && e.message.endsWith(')'));
    boundedVerdict={status:'refused',position,code,reason:e.message.slice(prefix.length,-1)};
  }
  assert.deepEqual(boundedVerdict,ordinaryVerdict);
  assert.equal(rows.length, events.length);
  for(const [position,row] of rows.entries()) {
    assert.equal(row.position,position);
    assert.equal(row.type,events[position].type);
    assert.equal(row.outcome, replacement && position===replacement.position?'refused':'accepted');
    assert.ok(row.cold.every(p=>Number.isSafeInteger(p)&&p>=0&&p<position));
    let credited=0;
    for (const scan of row.scans) {
      const oracle = namedByEvent.get(position);
      assert.equal(oracle?.id,scan.dutyId,'no independent pre-event duty record for '+position);
      scan.named=oracle.positions;
      const extra=scan.requests.filter(p=>!scan.named.includes(p));
      const valid=extra.length===0 && scan.requests.length<=scan.named.length;
      check('duty-evidence-bound',valid,{position,type:row.type,dutyId:scan.dutyId,named:scan.named,
        requests:scan.requests.length,unlisted:extra.length,firstUnlisted:extra[0]});
      if(valid) credited+=scan.cold.length;
    }
    check('per-event-rereads',row.rereads<=64 || row.rereads-credited<=64,
      {position,type:row.type,rereads:row.rereads,credited});
  }
  writeFileSync(join(output,'events.jsonl'),rows.map(r=>JSON.stringify(r)).join('\n')+'\n');
  if (session) {
    const reads=readReport().counters;
    assert.ok(totals.eventRereads>=reads.rereads && totals.entityHydrations>=reads.hydrations);
    check('whole-replay-rereads',totals.eventRereads<=4*events.length,{...totals,limit:4*events.length});
    if (mode === 'full') {
      const kinds=['authority','budget','ownerKeyEpoch','witnessBinding','witnessPolicy','storageGeneration','storageSlot','recordRetention','genesis','historyVersion'];
      const byKind=Object.fromEntries(kinds.map(k=>[k,{records:0,bytes:0}]));
      for (const entry of ordinary.stateRecords.values()) if (Object.hasOwn(byKind,entry.kind)) {
        const row=byKind[entry.kind]; row.records++; row.bytes+=Buffer.byteLength(canonicalRecordText(entry.record));
      }
      const sum=Object.values(byKind).reduce((a,b)=>a+b.bytes,0);
      const reported=session.memoryInputs().values.residentPopulationBodyBytes;
      population={byKind,sum,reported};
      check('resident-population',sum===reported,{sum,reported});
    }
    const historyId=ordinary.eventHistoryHashes[0];
    const queries=createHistoryFactsQueries(session,()=>{},()=>{},
      {historyId,head:ordinary.head,bytes:bytes.length,sha256:digest(bytes)},undefined,ledger);
    capacity=queries.capacity();
    assert.deepEqual(capacity,capacityOf(ordinary));
    const ids=[...ordinary.intentDeclarations.keys()];
    const hashes=[];
    for(let first=0;first<ids.length;first+=64) {
      const selectors=ids.slice(first,first+64).map(operationId=>({operationId,packedItem:null}));
      const batch=queries.recordReads(selectors);
      assert.ok(queries.issued(batch));
      const plain=x=>JSON.parse(JSON.stringify(x));
      assert.deepEqual(plain(batch.rows),selectors.map(selector=>plain({selector,operation:projectRecordReadFacts(ordinary,historyId,undefined,selector)})));
      hashes.push(digest(JSON.stringify(batch.rows)));
    }
    recordReads={rows:ids.length,batchHashes:hashes};
    duties=observeDutyQuery(()=>queries.dutySummary());
    const ordinaryCounts=summarizeDutiesInReads(ordinary,fn=>fn());
    assert.deepEqual(duties.counts,ordinaryCounts);
    assert.deepEqual(duties.visits,[...ordinary.attemptDuties.keys()]);
    check('one-duty-resident',duties.peak.length===(duties.visits.length?1:0),{visits:duties.visits,simultaneous:duties.peak});
  }
} finally {
  try {session?.close();} finally {try {ledger.close();} finally {closeSync(fd);if(replacement)unlinkSync(file);}}
}
const rotation=rows.at(-1).type==='OWNER_KEYS_ROTATED'?rows.at(-1):undefined;
const summary={fixture,variant,control,mode,inputSha256:digest(bytes),storeOptions,ordinaryVerdict,boundedVerdict,
  events:events.length,totals,applicationCounters:readReport().counters,maxRereads:Math.max(...rows.map(r=>r.rereads)),
  rotation,population,duties,recordReads,capacity,findings};
writeFileSync(join(output,'result.json'),JSON.stringify(summary,null,2)+'\n');
console.log(JSON.stringify({fixture,variant,control,events:events.length,findings}));
if (findings.length) process.exitCode=1;
