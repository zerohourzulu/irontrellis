import "../../../scripts/test-runner-only.mjs"; import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FORMAT2_3_VERSIONS } from '../src/events.ts';
import { admissionLapseFailure, createReplayState, dispatchEffectCount, indexDispatchEffect, indexLatestRefusal, indexedLatestRefusal, indexOverrideCoverage, overrideEventCovered, receiptByDigest, recordCounterpartyEnvelope, counterpartyEnvelopeAmount, indexObservation, observationEarliestOf, observationPositionOf, observationIndexOf } from '../src/state.ts';
import { admissionBudgetFactsKey } from '../src/budgets.ts';
import { upperRecordDelta } from '../src/state-records.ts';

// A synthetic reducer-state test, not a signed-history benchmark. The traps
// make the old whole-history scans fail regardless of machine speed.
test('1000 fenced closures use per-intent evidence indexes rather than scanning history', () => {
  const s = createReplayState('irontrellis-event/2');
  s.genesis = { versions: FORMAT2_3_VERSIONS };
  s.authorities.set('grant:1', {grant:{constraints:{}}});
  const hash = `0x${'1'.repeat(64)}`, count = 1000;
  for (let i = 0; i < count; i++) {
    const id = `intent:${i}`, eventId = `admit:${i}`;
    s.events.push({id:eventId,type:'TRANSACTION_INTENT_ADMITTED',timestamp:1,data:{authorizationProof:{controllingAuthorityIds:['grant:1']}}});
    s.eventHistoryHashes.push(hash);
    s.intentAdmissions.set(id,{intentId:id, admissionEventId:eventId,admissionEventPosition:i,admissionHead:{hash,position:i,canonicalTime:1}});
  }
  s.events.some = () => { throw new Error('whole event history scanned'); };
  s.effects.values = () => { throw new Error('all effects scanned'); };
  s.reconciliationObservations.values = () => { throw new Error('all observations scanned'); };
  s.recordRefs.keys = () => { throw new Error('all record references scanned'); };
  for (let i = 0; i < count; i++) {
    const id=`intent:${i}`;
    const closure={id:`close:${i}`,type:'ADMISSION_LAPSE_RECORDED',timestamp:10,data:{intentId:id,
      evidenceReference:{eventId:`admit:${i}`,type:'TRANSACTION_INTENT_ADMITTED',position:i,recordHash:hash},
      lapses:[{cause:'FENCED'}],observation:'NOT_DISPATCHED_BY_THIS_HOST'}};
    assert.equal(admissionLapseFailure(s, closure), undefined, id);
  }
});

test('override coverage lookup does not scan unrelated owner dispositions', () => {
  const s = createReplayState('irontrellis-event/2');
  for (let i = 0; i < 10000; i++) s.overrideDispositions.set(`intent:${i}`, { path: 'other', coveredEventIds: [`event:${i}`] });
  indexOverrideCoverage(s, 'path:a', ['event:1', 'event:2']);
  s.overrideDispositions.values = () => { throw new Error('all dispositions scanned'); };
  assert.equal(overrideEventCovered(s, 'path:a', 'event:1'), true);
  assert.equal(overrideEventCovered(s, 'path:b', 'event:1'), false);
  assert.equal(overrideEventCovered(s, 'path:a', 'event:3'), false);
});

test('latest refusal lookup stays indexed with unrelated refusals', () => {
  const s = createReplayState('irontrellis-event/2');
  for (let i = 0; i < 10000; i++) s.refusals.set(`ref:${i}`, { actorId: `actor:${i}`, position: i });
  s.refusals.set('ref:target', { actorId: 'actor:target', position: 10000 });
  indexLatestRefusal(s, 'actor:target', 'ref:target');
  s.refusals.values = () => { throw new Error('all refusals scanned'); };
  assert.equal(indexedLatestRefusal(s, 'actor:target').position, 10000);
  assert.equal(indexedLatestRefusal(s, 'actor:absent'), undefined);
});

test('admission record accounting does not enumerate unrelated usage keys', () => {
  const s = createReplayState('irontrellis-event/2');
  for (let i = 0; i < 10000; i++) s.budgetUsage.set(`unrelated:${i}/0`, { budgetId: `unrelated:${i}`, periodIndex: 0, amount: '0', count: 0 });
  s.budgetUsage.keys = () => { throw new Error('all budget usage scanned'); };
  const event = { id: 'event:1', type: 'TRANSACTION_INTENT_ADMITTED', timestamp: 1, data: { intentId: 'intent:1', authorizationProof: { controllingAuthorityIds: [] } } };
  assert.equal(upperRecordDelta(s, event, 1), 20);
  s.recordRefs.set(admissionBudgetFactsKey('intent:1'), { entries: [['budget:1', 0], ['budget:2', 1]] });
  assert.equal(upperRecordDelta(s, event, 1), 22);
});

test('distinct receipt and equivocation digests do not copy previous digest collections', () => {
  const s = createReplayState('irontrellis-event/2');
  let sets = 0, gets = 0, has = 0;
  const set = s.recordRefs.set.bind(s.recordRefs), get = s.recordRefs.get.bind(s.recordRefs), contains = s.recordRefs.has.bind(s.recordRefs);
  s.recordRefs.set = (k, v) => { sets++; return set(k, v); };
  s.recordRefs.get = k => { gets++; return get(k); };
  s.recordRefs.has = k => { has++; return contains(k); };
  s.recordRefs[Symbol.iterator] = () => { throw new Error('global reference scan'); };
  for (let i = 0; i < 1000; i++) {
    const digest = `0x${i.toString(16).padStart(64, '0')}`;
    recordCounterpartyEnvelope(s, 'intent:1', 'cp:1', digest, String(i), `event:${i}`);
    indexObservation(s, 'stream:1', 'ref:1', digest, i);
    assert.equal(counterpartyEnvelopeAmount(s, 'intent:1', 'cp:1', digest), String(i));
    assert.equal(observationPositionOf(s, 'stream:1', 'ref:1', digest), i);
  }
  assert.equal(observationEarliestOf(s, 'stream:1', 'ref:1'), 0);
  assert.equal(sets, 5000);
  assert.equal(gets, 3001);
  assert.equal(has, 0);
  const view = observationIndexOf(s, 'stream:1', 'ref:1');
  assert.equal(Object.keys(view.digests).length, 1000);
  assert.equal(view.digests[`0x${(999).toString(16).padStart(64, '0')}`], 999);
});

test('effect count and receipt lookup use a constant number of indexed operations as unrelated history grows', () => {
  const s = createReplayState('irontrellis-event/2');
  const digest = `0x${'a'.repeat(64)}`;
  recordCounterpartyEnvelope(s, 'intent:1', 'cp:1', digest, '7', 'event:receipt');
  indexDispatchEffect(s, 'intent:1');
  for (let i = 0; i < 10000; i++) {
    s.recordRefs.set(`unrelated:${i}`, { present: true });
    s.effects.set(`effect:${i}`, { intentId: `other:${i}` });
    s.events.push({ id: `event:${i}` });
  }
  let gets = 0;
  const original = s.recordRefs.get.bind(s.recordRefs);
  s.recordRefs.get = key => { gets++; return original(key); };
  s.effects.values = () => { throw new Error('global effects scanned'); };
  s.events[Symbol.iterator] = () => { throw new Error('event history scanned'); };
  assert.equal(dispatchEffectCount(s, 'intent:1'), 1);
  assert.deepEqual(receiptByDigest(s, digest), { intentId: 'intent:1', eventId: 'event:receipt' });
  assert.equal(gets, 2);
});
