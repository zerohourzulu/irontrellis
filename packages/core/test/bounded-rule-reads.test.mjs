// Exercise the production maps, record store and replay transition with one event cached.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, openSync, closeSync} from 'node:fs';
import {packedItemFacts} from '../src/packed-item-facts.ts';
import {successionCandidates} from '../src/replay-event-positions.ts';
import {createOrdinaryReplayState, forkReplayStatePrivate} from '../src/state.ts';
import {applyEvent} from '../src/replay.ts';
import {evidenceFor} from '../src/authority.ts';
import {installEntityRuntime, entityRuntime} from '../src/entity-runtime.ts';
import {OwnerMemoryLedger} from '../src/owner-memory-ledger.ts';
import {lifecycleAuthorizationHash} from '../src/session-auth.ts';
import {signHash} from './helpers/duty-fixture.mjs';
import {LEDGER} from './support/seams-live.mjs';
import {withNativeOwner} from '../src/native-buffer-owner.ts';
import {inspectOperands} from './support/mem52/native-operands.mjs';
import {deriveDutyEvidenceIndex} from '../src/duty-policy.ts';
import {openCombinedReplaySession} from '../src/combined-replay-session.ts';
import {createHistoryFactsQueries} from '../src/history-facts-queries.ts';

const format = 'irontrellis-event/2';
const cold = {eventCacheEntries:1, bodyBudgetBytes:0, entityCacheBudgetBytes:0};
const vectors = new URL('../../../conformance/v2-regenerated/histories/', import.meta.url);
const events = name => JSON.parse(readFileSync(new URL(name, vectors), 'utf8'));

function replayThrough(t, input, end) {
  const ledger = new OwnerMemoryLedger({stage3A:true});
  const state = installEntityRuntime(createOrdinaryReplayState(format), {...cold, memoryLedger:ledger});
  const rt = entityRuntime(state);
  t.after(() => { try { rt.close(); } finally { ledger.close(); } });
  const reads = [];
  const backing = rt.eventPayloads, get = backing.get.bind(backing);
  backing.get = p => { if (p < backing.table.length) reads.push(p); return get(p); };
  function apply(event) {
    reads.length = 0;
    const result = applyEvent(state,event);
    assert.ok(result.ok, result.reason);
    return [...reads];
  }
  input.slice(0,end).forEach(apply);
  return {state, rt, reads, apply};
}

test('duty evidence reads the named events in position order, including contests and multiple receipts', async t => {
  const input = events('duty-policy-v2.json');
  const {state,rt,reads,apply} = replayThrough(t,input,input.length);
  const template = events('handover-v2.json')[15].data;
  const binding = {runtimeSessionId:'session', credentialKeyId:'key', controlEpoch:1};
  for (const digit of ['a','b']) {
    const data = {...template, intentId:'job', issuerAgentId:'worker', roleId:'role', roleTenureId:'tenure',
      runtimeSessionId:'session', receiptContentHash:'0x'+digit.repeat(64)};
    delete data.recordAuthorization;
    const event = {id:'receipt:'+digit, type:'RECEIPT_RECORDED', timestamp:state.head.canonicalTime, data};
    const hash = lifecycleAuthorizationHash(state.genesis.domain,event,state.head,binding);
    apply({...event, data:{...data,recordAuthorization:{...binding,hash,signature:await signHash(hash)}}});
    input.push(event);
  }
  const dutyId = input[19].data.dutyId;
  rt.read(() => {
    state.attemptDuties.get(dutyId); // The evidence iterator runs after the duty is hydrated.
    reads.length = 0;
    const result = deriveDutyEvidenceIndex(state,dutyId);
    const expected = [10,11,12,14,18,19,20,21];
    assert.deepEqual(result.records.map(r=>r.eventId),expected.map(p=>input[p].id));
    assert.deepEqual(reads, expected);
  });
});

test('obligation reassignment skips unrelated history before matching termination and transfer', t => {
  const input = events('handover-v2.json');
  const {apply} = replayThrough(t,input,21);
  const reads = apply(input[21]);
  assert.ok(reads.includes(17) && reads.includes(18));
  assert.ok(!reads.includes(1), 'unrelated principal creation read during succession');
});

test('a generation index miss reads no older event', t => {
  const input = events('../../v2-version-set-2-4/histories/native-v2-4.json');
  const {apply} = replayThrough(t,input,3);
  for (const event of input.slice(3)) assert.deepEqual(apply(event), []);
});

const generationVector = suffix => events('../../v2-version-set-2-4/vectors.json')
  .find(v => v.id === 'replay/v2vs24/rejects-generation-reused' + suffix).events;

test('a generation hit confirms one indexed event and packed permits confirm the slot', t => {
  const input = generationVector('');
  const {state, rt, reads} = replayThrough(t, input, 4);
  const {generationId, slot} = input[3].data;
  const other = input[4].data.slot;
  assert.notEqual(slot, other);
  rt.read(() => {
    const request = {finalPosition: 3, permit: {approvedPosition: 3, generationId}};
    assert.equal(packedItemFacts(state, slot, request).permit.generationRecordedForSlot, true);
    assert.equal(packedItemFacts(state, other, request).permit.generationRecordedForSlot, false);
  });
  const before = rt.eventPayloads.metrics();
  assert.equal(before.cachedEvents, 0);
  reads.length = 0;
  const refused = applyEvent(state, input[4]);
  assert.equal(refused.ok, false);
  assert.equal(refused.code, 'TRANSITION_INVALID');
  assert.equal(refused.reason, 'GENERATION_REUSED: the generationId was used before');
  assert.deepEqual(reads, [3]);
  assert.equal(rt.eventPayloads.metrics().eventRereads - before.eventRereads, 1);
});

test('a private fork confirms generation reuse across its split and reassigns through its own suffix', t => {
  const reuse = generationVector('-three-back');
  const handover = events('handover-v2.json').slice(0, 22);
  // Position 5 is first in the private suffix, then in the committed prefix.
  // For handover only termination 17 is committed; transfer 18 is private.
  for (const [input, split] of [[reuse, 5], [reuse, 6], [handover, 18]]) {
    const ordinary = createOrdinaryReplayState(format);
    const {state, rt, reads} = replayThrough(t, input, split);
    for (const e of input.slice(0, split)) assert.ok(applyEvent(ordinary, e).ok);
    rt.read(() => {
      const fork = forkReplayStatePrivate(state);
      for (const [p, e] of input.entries()) {
        if (p < split) continue;
        if (e.type === 'OBLIGATION_PERFORMANCE_ASSIGNED') {
          const obligation = fork.obligations.get(e.data.obligationId).record;
          const to = fork.roles.get(obligation.durableRoleId).currentTenureId;
          assert.deepEqual([...successionCandidates(fork, e.data.fromAgentId, obligation.creationRoleTenureId, to)], [17, 18]);
        }
        const expected = applyEvent(ordinary, e);
        reads.length = 0;
        const result = applyEvent(fork, e);
        assert.deepEqual(result, expected);
        if (!result.ok) {
          assert.equal(p, reuse.length - 1);
          assert.match(result.reason, /GENERATION_REUSED/);
          assert.deepEqual(reads, split === 5 ? [] : [5]);
        }
      }
      assert.deepEqual(fork.head, ordinary.head);
      assert.equal(fork.stateRoots.at(-1), ordinary.stateRoots.at(-1));
      assert.equal(state.events.length, split);
    });
  }
});

test('the first admission uses the evidence selectors accumulated with the prefix', t => {
  const input = events('rich-v2.json');
  const {apply} = replayThrough(t,input,21);
  assert.ok(!apply(input[21]).includes(19), 'unrelated counterparty registration read at first admission');
});

test('accepted grants and revocations leave no authority changes for the next evidence query to reread', t => {
  const input = events('authority-v2.json');
  const firstGrant = input.findIndex(e => e.type === 'AUTHORITY_GRANTED');
  const revoke = input.findIndex(e => e.type === 'AUTHORITY_REVOKED');
  assert.ok(firstGrant > 0 && revoke > firstGrant + 1);
  const {state, rt, reads, apply} = replayThrough(t, input, firstGrant);
  const query = () => rt.read(() => evidenceFor(state));
  query();
  for (const event of input.slice(firstGrant, revoke)) {
    assert.equal(event.type, 'AUTHORITY_GRANTED');
    apply(event);
  }
  reads.length = 0;
  query();
  assert.deepEqual(reads, [], 'the next query reread accepted grants');
  apply(input[revoke]);
  reads.length = 0;
  query();
  assert.deepEqual(reads, [], 'the next query reread the accepted revocation');
});

test('extending the authority memo skips the previous consumption and receipt', t => {
  const input = events('rich-v2.json');
  const {apply} = replayThrough(t,input,25);
  const reads = apply(input[25]);
  assert.ok(!reads.includes(22) && !reads.includes(23), 'unrelated prior intent lifecycle read');
});

test('the duty-summary query releases a visit before advancing the key iterator', t => {
  const file = openSync(new URL('duty-policy-v2.jsonl',vectors),'r');
  const ledger = new OwnerMemoryLedger({stage3A:true});
  let session;
  t.after(() => { try { session?.close(); } finally { try { ledger.close(); } finally { closeSync(file); } } });
  session = openCombinedReplaySession(file,{storeOptions:cold,memoryLedger:ledger}).session;
  const reads = [];
  session.withRead(state => {
    const rt = entityRuntime(state), original = rt.read.bind(rt);
    let frame;
    const duties = state.attemptDuties, get = duties.get, keys = duties.keys;
    duties.get = function(id) { frame.push('body'); return get.call(this,id); };
    duties.keys = function*() { yield* keys.call(this); frame.push('end'); };
    rt.read = operation => {
      frame = [];
      reads.push(frame);
      try { return original(operation); } finally { frame = undefined; }
    };
  });
  const counts = createHistoryFactsQueries(session,()=>{},()=>{},{}).dutySummary();
  assert.equal(counts.total,1);
  assert.ok(reads.some(frame=>frame.includes('body')) && reads.some(frame=>frame.includes('end')));
  assert.ok(!reads.some(frame=>frame.includes('body') && frame.includes('end')), 'duty still pinned when iterator advances');
});


test('long selector keys are charged when their first lookup encodes them', t => {
  let enumerate;
  LEDGER.buffers = (_owner, read) => { enumerate = read; };
  t.after(() => { delete LEDGER.buffers; });
  const {rt} = replayThrough(t, [], 0);
  const probe = inspectOperands(visitor => enumerate(visitor));
  try {
    const present = withNativeOwner(rt.ledger, () => rt.packedItemGenerations.has('x'.repeat(2106)));
    assert.equal(present, false);
    probe.verify();
  } finally { probe.close(); }
});
