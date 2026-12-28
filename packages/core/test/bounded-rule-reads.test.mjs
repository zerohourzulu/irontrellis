// Exercise the production maps, record store and replay transition with one event cached.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, openSync, closeSync, mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {packedItemFacts} from '../src/packed-item-facts.ts';
import {successionCandidates} from '../src/replay-event-positions.ts';
import {createOrdinaryReplayState, forkReplayStatePrivate} from '../src/state.ts';
import {applyEvent} from '../src/replay.ts';
import {evidenceFor, authorizeState} from '../src/authority.ts';
import {createLocalDomain, createLocalOwner, openLocalOwner} from '../src/owner.ts';
import {generateKeyPair} from '../src/crypto/suites.ts';
import {tracked} from './support/tmp.mjs';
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

// Every record that narrows a permission, and the passing of a grant's end date: the decision right after it, on the bounded
// owner that applied it (asked before too, so its authority memo is in use), on a second bounded owner opened afterwards,
// and on two ordinary owner handles of the same file. A memo that misses a revocation or a prohibition turns these rows red.
test('the decision directly after each narrowing sees it, on the same bounded owner and on a second one', async t => {
  const dir = tracked(mkdtempSync(join(tmpdir(),'irontrellis-narrow-')));
  t.after(() => rmSync(dir,{recursive:true,force:true}));
  const config = {historyFile:join(dir,'history.jsonl'), domain:createLocalDomain(), owner:'operations', controller:'operator', now:() => 100, witness:false};
  const writer = await createLocalOwner(config);
  t.after(() => writer.close());
  // One agent per case: among several refused grants of one agent the leading reason goes by a fixed order, not by the call.
  for (const id of ['bea','carl','dora','erik','finn','gina','heir']) await writer.createAgent({id});
  for (const [agent,role] of [['bea','reviewer'],['carl','lead']]) {
    await writer.createRole({id:role});
    await writer.appoint({agent,role,tenure:role+':1',number:1});
  }
  await writer.declareSuccession({id:'rule:carl',from:'carl',to:'heir',role:'lead'});
  await writer.admitRuntime({session:'session:1',agent:'bea',epoch:1,key:'key:1',credential:generateKeyPair('ed25519','key:1').credential,expiresAt:9000});
  const grant = (id,to,extra={}) => writer.grant({id,to,actions:['read'],resources:['file:'+id],expiresAt:9000,...extra});
  await grant('revoked','gina');
  await grant('parent','carl',{delegable:1});
  await writer.delegate({id:'child',from:'carl',to:'erik',parent:'parent',actions:['read'],resources:['file:parent'],expiresAt:9000});
  await grant('lead','carl',{delegable:1});
  await writer.delegate({id:'led',from:'carl',to:'dora',parent:'lead',actions:['read'],resources:['file:lead'],expiresAt:9000});
  await grant('barred','bea');
  await grant('rooted','bea',{delegable:1});
  await grant('ended','finn',{expiresAt:500});
  await grant('fenced','bea');
  const other = openLocalOwner(config);
  t.after(() => other.close());
  const bounded = replayThrough(t,writer.exportHistory(),writer.exportHistory().length);
  const ask = (state,actor,file,at,session) => {
    const {decision,code,failingAuthorityId,failures} = authorizeState(state,{expectedHistoryHead:state.head, domain:state.genesis.domain, policyVersion:state.genesis.policyVersion,
      rootRecognitionPolicy:state.genesis.rootRecognitionPolicy, request:{actorId:actor,action:'read',resource:'file:'+file,claimedAt:at}, evaluationTime:at, consequential:session,
      ...(session ? {binding:{runtimeSessionId:'session:1',credentialKeyId:'key:1',controlEpoch:1,roleId:'reviewer',roleTenureId:'reviewer:1',runtimeSignature:'0x'+'00'.repeat(64)}} : {})});
    return decision === 'ALLOW' ? 'ALLOW' : [decision,code,failingAuthorityId ?? failures?.[0]?.failingAuthorityId ?? null].join(' ');
  };
  const rows = [
    ['revocation', () => writer.revoke('revoked'), ['gina','revoked',100], 'ALLOW', 'DENY REVOKED revoked'],
    ['revocation of the parent', () => writer.revoke('parent'), ['erik','parent',100], 'ALLOW', 'DENY REVOKED parent'],
    ['prohibition, global', () => writer.prohibit({id:'no-barred',actions:['read'],resources:['file:barred'],subject:'bea',global:true,expiresAt:9000}), ['bea','barred',100], 'ALLOW', 'DENY PROHIBITED no-barred'],
    ['prohibition, inside a root', () => writer.prohibit({id:'no-rooted',actions:['read'],resources:['file:rooted'],subject:'bea',root:'rooted',expiresAt:9000}), ['bea','rooted',100], 'ALLOW', 'DENY PROHIBITED no-rooted'],
    ['termination of the grantor', () => writer.terminate({agent:'carl',succession:'rule:carl',role:'lead',tenure:'lead:1'}), ['dora','lead',100], 'ALLOW', 'DENY NO_AUTHORITY lead'],
    ['epoch advance', () => writer.advanceEpoch({agent:'bea',from:1,to:2}), ['bea','fenced',100,true], 'DENY INTENT_REQUIRED ', 'DENY SESSION_FENCED '],
  ];
  const seen = [];
  for (const [name,narrow,[actor,file,at,session=false],before,after] of rows) {
    const answer = state => ask(state,actor,file,at,session);
    seen.push([name,'before',bounded.rt.read(() => answer(bounded.state)),before]);
    if (!session) for (const handle of [writer,other]) assert.equal(handle.authorize({actor,action:'read',resource:'file:'+file},{at}).decision,'ALLOW',name);
    const known = bounded.state.events.length;
    await narrow();
    const input = writer.exportHistory();
    assert.ok(input.length > known,name);
    input.slice(known).forEach(bounded.apply);
    const second = replayThrough(t,input,input.length);
    seen.push([name,'same bounded owner',bounded.rt.read(() => answer(bounded.state)),after]);
    seen.push([name,'second bounded owner',second.rt.read(() => answer(second.state)),after]);
    if (!session) for (const [label,handle] of [['same handle',writer],['second handle',other]]) {
      const {decision,evidence} = handle.authorize({actor,action:'read',resource:'file:'+file},{at});
      seen.push([name,label,[decision,evidence.code,evidence.failingAuthorityId ?? evidence.failures?.[0]?.failingAuthorityId ?? null].join(' '),after]);
    }
  }
  // No record: the end date passes, and the same owners are asked at the last moment inside it and at the first one after it.
  for (const [at,expected] of [[499,'ALLOW'],[500,'DENY EXPIRED ended']]) seen.push(['expiry','at '+at,bounded.rt.read(() => ask(bounded.state,'finn','ended',at,false)),expected]);
  // The terminated agent itself.
  seen.push(['termination','of the actor',bounded.rt.read(() => ask(bounded.state,'carl','lead',100,false)),'DENY AGENT_INACTIVE ']);
  assert.deepEqual(seen.map(([name,where,got]) => [name,where,got]), seen.map(([name,where,,expected]) => [name,where,expected]));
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
