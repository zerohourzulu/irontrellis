// Run from the H10 root with one JSON history or release-writer JSONL history.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual} from 'node:util';
import {applyEvent} from '../../src/replay.ts';
import {admittedBudgetFacts, admissionBudgetFactsKey} from '../../src/budgets.ts';
import {entityRuntime, installEntityRuntime} from '../../src/entity-runtime.ts';
import {OwnerMemoryLedger} from '../../src/owner-memory-ledger.ts';
import {counterpartyEnvelopeAmount, createOrdinaryReplayState, forkReplayStatePrivate,
  readAdmissionBudgetFacts, receiptByDigest, recordCounterpartyEnvelope, rememberAdmissionBudgetFacts} from '../../src/state.ts';
import {envelopeDigest} from '../../src/session-auth.ts';

const file = process.argv[2];
const stage3A = process.argv.includes('--stage3a');
const inventoryArg = process.argv.find(arg => arg.startsWith('--inventory='));
const inventory = JSON.parse(readFileSync(inventoryArg?.slice('--inventory='.length) ?? new URL('./mem52-logical-refs.json',import.meta.url)));
const namespaces = new Map(inventory.rows.map(row => [row.namespace,row]));
const bytes = readFileSync(file);
const events = file.endsWith('.jsonl') ? bytes.toString().trimEnd().split('\n').map(l => JSON.parse(l).event) : JSON.parse(bytes);
const captured = new Map();
class InspectLedger extends OwnerMemoryLedger {
  registerCounted(name,provider,version,line,dynamic) {
    if (name === 'referenceMetadata' || name === 'factIndex') captured.set(name,{provider,line});
    return super.registerCounted(name,provider,version,line,dynamic);
  }
}
const ordinary = createOrdinaryReplayState('irontrellis-event/2');
const bounded = installEntityRuntime(createOrdinaryReplayState('irontrellis-event/2'), {
  memoryLedger:new InspectLedger({stage3A}), bodyBudgetBytes:0, entityCacheBudgetBytes:0, eventCacheEntries:1
});
const runtime = entityRuntime(bounded);
const report = {file,stage3A,sha256:createHash('sha256').update(bytes).digest('hex'),events:events.length,entryComparisons:0,
  namespaces:{},admissions:0,matchedBudgetRows:0,receipts:0,allocationRows:[],forks:0};
let previous = new Map();
const admissions = new Map();
const receipts = new Map();

function buffersOf(views) {
  return new Set(Array.from(views, view => view.buffer));
}
function checkAllocation(name,views) {
  const {provider,line} = captured.get(name);
  assert.equal(line,'tables');
  const expected = buffersOf(views), actual = buffersOf(provider());
  assert.equal(actual.size,expected.size);
  for (const buffer of expected) assert(actual.has(buffer),name+' backing identity');
  return {name,buffers:actual.size,bytes:[...actual].reduce((n,b)=>n+b.byteLength,0)};
}
function checkFork(state) {
  const fork = forkReplayStatePrivate(state);
  if (!fork) return;
  const digest = '0x'+'e'.repeat(64);
  const before = [...state.recordRefs.keys()];
  assert.equal(receiptByDigest(state,digest),undefined);
  recordCounterpartyEnvelope(fork,'m10-fork','counterparty',digest,'9','fork-event');
  assert.equal(counterpartyEnvelopeAmount(fork,'m10-fork','counterparty',digest),'9');
  assert.deepEqual(receiptByDigest(fork,digest),{intentId:'m10-fork',eventId:'fork-event'});
  assert.equal(receiptByDigest(state,digest),undefined);
  const facts = new Map([['budget-b',null],['budget-a',0]]);
  rememberAdmissionBudgetFacts(fork,'m10-fork',facts);
  assert.deepEqual([...readAdmissionBudgetFacts(fork,'m10-fork')],[...facts]);
  assert.equal(readAdmissionBudgetFacts(state,'m10-fork'),undefined);
  assert.deepEqual([...state.recordRefs.keys()],before);
  report.forks++;
}
try {
  for (const [position,event] of events.entries()) {
    const admission = event.type === 'TRANSACTION_INTENT_ADMITTED';
    if (admission) {
      const request = {...event.data.authorizationProof.request};
      if (request.amount !== undefined) request.amount = BigInt(request.amount);
      admissions.set(event.data.intentId,[...admittedBudgetFacts(ordinary,request,event.timestamp)]);
    }
    for (const state of [ordinary,bounded]) {
      const verdict = applyEvent(state,event);
      assert(verdict.ok,JSON.stringify({file,position,verdict}));
    }
    if (event.type === 'COUNTERPARTY_RECEIPT_RECORDED') {
      const {intentId,envelope} = event.data;
      const digest = envelopeDigest(envelope);
      receipts.set(digest,{intentId,eventId:event.id,counterpartyId:envelope.counterpartyId,amount:envelope.amount});
      report.receipts++;
    }
    runtime.read(() => {
      const expected = [...ordinary.recordRefs];
      assert.equal(bounded.recordRefs.size,expected.length);
      assert.deepEqual([...bounded.recordRefs.keys()],expected.map(([key])=>key));
      assert.deepEqual([...bounded.recordRefs.entries()],expected);
      report.entryComparisons += expected.length;
      for (const [key,value] of expected) {
        const [name,...components] = key.split('\0');
        const definition = namespaces.get(name);
        assert(definition,'missing namespace '+name);
        assert.equal(components.length,definition.components.length,'key arity '+name);
        const row = report.namespaces[name] ??= {insertions:0,replacements:0};
        if (!previous.has(key)) row.insertions++;
        else if (!isDeepStrictEqual(value,previous.get(key))) row.replacements++;
      }
      previous = new Map(expected);
      if (admission) {
        const id = event.data.intentId;
        const facts = admissions.get(id);
        for (const state of [ordinary,bounded]) {
          assert.deepEqual([...readAdmissionBudgetFacts(state,id)],facts);
          assert.deepEqual(state.recordRefs.get(admissionBudgetFactsKey(id)),{entries:facts});
        }
        report.admissions++;
        report.matchedBudgetRows += facts.length;
      }
      if (position !== events.length-1) return;
      assert.deepEqual([...bounded.recordRefs],expected);
      assert.deepEqual([...bounded.recordRefs.values()],expected.map(([,v])=>v));
      const fromCallback = [];
      bounded.recordRefs.forEach((value,key,map)=>{assert.equal(map,bounded.recordRefs);fromCallback.push([key,value]);});
      assert.deepEqual(fromCallback,expected);
      for (const [key,value] of expected) {
        assert(bounded.recordRefs.has(key));
        assert.deepEqual(bounded.recordRefs.get(key),value);
      }
      for (const [id,facts] of admissions) assert.deepEqual([...readAdmissionBudgetFacts(bounded,id)],facts);
      for (const [digest,{intentId,eventId,counterpartyId,amount}] of receipts) {
        assert.equal(counterpartyEnvelopeAmount(bounded,intentId,counterpartyId,digest),amount);
        assert.deepEqual(receiptByDigest(bounded,digest),{intentId,eventId});
        assert.equal(counterpartyEnvelopeAmount(bounded,intentId,'absent-counterparty',digest),undefined);
      }
      const refs = runtime.outcomeReferences.workFileBacking(), facts = runtime.factRows;
      const covered = expected.filter(([k])=>k.startsWith('overrideCoverage\0')).length;
      assert.equal(refs.size,expected.length-covered);
      assert.equal(facts.size,admissions.size);
      assert.equal(facts.entryCount,[...admissions.values()].reduce((n,list)=>n+list.length,0));
      const coverageKey = expected.find(([key])=>key.startsWith('overrideCoverage\0'))?.[0];
      if (coverageKey) {
        assert.throws(()=>bounded.recordRefs.delete(coverageKey),error=>error.code==='READ_UNAVAILABLE' &&
          error.detail.reason==='PROJECTION_UNSUPPORTED' && error.detail.field==='recordRefs');
        assert(bounded.recordRefs.has(coverageKey));
      }
      report.coverageDeleteRefusal = Boolean(coverageKey);
      report.referenceResidentRows = refs.residentCensus()?.rows ?? 0;
      report.allocationRows = [
        checkAllocation('referenceMetadata',stage3A ? refs.privateMemoryBuffers() : [...refs.rows.buffers(),...refs.lookup.privateMemoryBuffers()]),
        checkAllocation('factIndex',[...facts.keyRows.buffers(),...facts.valueRows.buffers(),...facts.lookup.privateMemoryBuffers()])
      ];
      for (const state of [ordinary,bounded]) checkFork(state);
    });
  }
} finally { runtime.close(); }
console.log(JSON.stringify(report,null,2));
