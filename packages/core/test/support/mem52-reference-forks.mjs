// Probe the synchronous trial API independently of event acceptance.
import assert from 'node:assert/strict';
import {entityRuntime,installEntityRuntime} from '../../src/entity-runtime.ts';
import {boundedFacts} from '../../src/entity-facts.ts';
import {admissionBudgetFactsKey} from '../../src/budgets.ts';
import {createOrdinaryReplayState, forkReplayStatePrivate, readAdmissionBudgetFacts, rememberAdmissionBudgetFacts,
  receiptByDigest, recordCounterpartyEnvelope, counterpartyEnvelopeAmount} from '../../src/state.ts';

const rows = Array.from({length:16},(_,i)=>['budget-'+i,i===0?null:i-1]);
assert.equal(boundedFacts(rows).length,16);
for (const invalid of [[...rows,['extra',0]],[rows[0],rows[0]],[['a',-1]],[['a',1.5]]]) {
  assert.throws(()=>boundedFacts(invalid),/ADMISSION_FACT_DOMAIN/);
}
const host = createOrdinaryReplayState('irontrellis-event/2');
const bounded = installEntityRuntime(createOrdinaryReplayState('irontrellis-event/2'),
  {bodyBudgetBytes:0,entityCacheBudgetBytes:0,eventCacheEntries:1});
const result = [];
function inspect(source,mode) {
  const fork = forkReplayStatePrivate(source);
  const key = admissionBudgetFactsKey('trial');
  const first = '0x'+'a'.repeat(64);
  rememberAdmissionBudgetFacts(fork,'trial',new Map(rows));
  assert.deepEqual([...readAdmissionBudgetFacts(fork,'trial')],rows);
  assert.equal(readAdmissionBudgetFacts(source,'trial'),undefined);
  const visible = fork.recordRefs.has(key);
  assert.equal(source.recordRefs.has(key),false);
  recordCounterpartyEnvelope(fork,'first','cp',first,'8');
  assert.equal(receiptByDigest(fork,first),undefined);
  const before = [...fork.recordRefs.keys()];
  recordCounterpartyEnvelope(fork,'first','cp',first,'9','event1');
  recordCounterpartyEnvelope(fork,'second','cp',first,'17','event2');
  assert.deepEqual([...fork.recordRefs.keys()].slice(0,before.length),before);
  assert.deepEqual(receiptByDigest(fork,first),{intentId:'second',eventId:'event2'});
  assert.equal(counterpartyEnvelopeAmount(fork,'first','cp',first),'9');
  assert.equal(counterpartyEnvelopeAmount(fork,'second','cp',first),'17');
  assert.equal(fork.recordRefs.has('counterpartyEnvelopes\0first\0cp'),false);
  assert.equal(source.recordRefs.size,0);
  result.push({mode,trialReadFactCount:rows.length,trialRecordRefsHasFact:visible,hostRecordRefsSize:source.recordRefs.size});
}
try {
  inspect(host,'ordinary');
  entityRuntime(bounded).read(()=>inspect(bounded,'bounded'));
} finally {entityRuntime(bounded).close();}
console.log(JSON.stringify({acceptedFactLimit:16,rejectedFactCases:4,results:result},null,2));
