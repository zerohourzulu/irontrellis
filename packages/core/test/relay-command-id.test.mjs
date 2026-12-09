// Real relay r4 command identity. These controls use signed relay histories below;
// no stand-in step or in-memory command suppression establishes idempotency.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { createRelayFixture, hooksWith } from './support/relay-fixture.mjs';

const core = await import('../src/index.ts');
const { relayCommandRowId } = await import('../src/events.ts');
const { hashCanonical } = await import('../src/hash.ts');
const { openRelayOperator, openHistoryStore } = await import('../src/store.ts');
const { generateKeyPair, signHashWith } = await import('../src/crypto/suites.ts');

const bytes = f => readFileSync(f.local.historyFile);
const commandRows = (f, intentId, commandId) => f.state().events.filter(event =>
  event.type === 'RELAY_COMPENSATION_RECORDED' && event.data.intentId === intentId && event.data.commandId === commandId);
const reason = expected => error => error.code === 'TRANSITION_REJECTED'
  && error.mayHaveCommitted === false && error.detail?.reason === expected;

async function pending(f, label) {
  const before = new Set(f.state().relays.keys());
  await f.seedPending(label);
  const added = [...f.state().relays.values()].filter(chain => !before.has(chain.intentId));
  assert.equal(added.length, 1, 'one real pending chain was seeded');
  assert.equal(added[0].status, 'PENDING');
  return added[0].intentId;
}

async function operator(t, f, signer = f.operatorSigner, host = () => true) {
  let signs = 0, hostCalls = 0;
  const handle = await openRelayOperator({ historyFile: f.local.historyFile, domain: f.local.domain,
    owner: f.local.owner, controller: f.local.controller, now: f.clock.now, session: signer.session,
    signHash(hash) { signs++; return signer.signHash(hash); }, storageBinding: f.storageBinding },
  { dispatchNotStarted(intentId, facts) { hostCalls++; return host(intentId, facts); } });
  t.after(() => handle.close());
  return { handle, counts: () => ({ signs, hostCalls }) };
}

function assertRecordedOnce(f, input, first) {
  const found = commandRows(f, input.intentId, input.commandId);
  assert.equal(found.length, 1, 'the real history has one row for the logical command');
  assert.equal(found[0].id, relayCommandRowId(input.intentId, input.commandId));
  assert.equal(first.eventId, found[0].id);
  return found[0];
}

// Start with an actual writer-produced row. Re-sign deliberate test changes so
// replay reaches the targeted rule rather than failing on a stale signature.
async function signedLike(f, prefix, original, changes = {}) {
  const replayed = core.replay(prefix);
  assert.equal(replayed.status, 'ACCEPTED', JSON.stringify(replayed));
  const data = { ...original.data, ...changes.data };
  return f.signedCompensation({ intentId: data.intentId, kind: data.kind, commandId: data.commandId, reason: data.reason,
    ...(Object.hasOwn(data, 'expiresAt') ? { expiresAt: data.expiresAt } : {}) },
  { events: prefix, eventId: changes.id ?? original.id, timestamp: replayed.state.head.canonicalTime + 1 });
}

function rejectReplay(prefix, event, expected) {
  const result = core.replay([...prefix, event]);
  assert.equal(result.status, 'REJECTED', `${expected}: accepted`);
  assert.equal(result.position, prefix.length);
  assert.ok(result.code === expected || String(result.reason).includes(expected),
    `${expected}: ${result.code} ${result.reason}`);
}

test('AT-105(a): the public command row id binds the command id to its intent with the pinned domain label', () => {
  assert.equal(core.relayCommandRowId, relayCommandRowId, 'the public pure helper is the writer/replay helper');
  assert.equal(relayCommandRowId('i', 'c'),
    'relay:' + hashCanonical(['irontrellis-relay-command/1', 'i', 'c'], 'sha256'));
  assert.match(relayCommandRowId('i', 'c'), /^relay:0x[0-9a-f]{64}$/);
  assert.notEqual(relayCommandRowId('i', 'c'), relayCommandRowId('i', 'd'));
  assert.notEqual(relayCommandRowId('i', 'c'), relayCommandRowId('j', 'c'));
  assert.notEqual(relayCommandRowId('i:c', 'd'), relayCommandRowId('i', 'c:d'),
    'canonical tuple boundaries are part of the identity');
  assert.equal(relayCommandRowId('i', 'c'), relayCommandRowId('i', 'c'),
    'the id is known before the first process attempts an append');
});

for (const kind of ['CANCELLED', 'RESCHEDULED', 'HELD', 'RELEASED']) {
  test(`AT-105(b-d,h): ${kind} requires signed commandId and its derived event id`, async t => {
    const f = await createRelayFixture(t), intentId = await pending(f, `format-${kind}`), op = await operator(t, f);
    if (kind === 'RELEASED') await op.handle.record({ intentId, kind: 'HELD', commandId: 'prepare', reason: 'operator' });
    const input = { intentId, kind, commandId: 'format', reason: 'operator',
      ...(kind === 'RESCHEDULED' ? { expiresAt: f.clock.now() + 120_000 } : {}) };
    const written = await op.handle.record(input), row = assertRecordedOnce(f, input, written);
    const events = f.state().events, position = events.findIndex(event => event.id === row.id), prefix = events.slice(0, position);
    assert.equal(core.replay([...prefix, row]).status, 'ACCEPTED');
    const withoutId = { ...row, data: { ...row.data } };
    delete withoutId.data.commandId;
    rejectReplay(prefix, withoutId, 'EVENT_DATA_INVALID');
    for (const wrongId of ['generated:other', relayCommandRowId(intentId, 'other'), relayCommandRowId('another-intent', 'format')]) {
      rejectReplay(prefix, await signedLike(f, prefix, row, { id: wrongId }), 'RELAY_COMMAND_ID');
    }
    rejectReplay(prefix, { ...row, data: { ...row.data, commandId: 'tampered-after-signing' } }, 'RELAY_AUTHORIZATION_INVALID');
    const expiredWithCommand = { ...row, data: { ...row.data, kind: 'EXPIRED' } };
    delete expiredWithCommand.data.expiresAt;
    rejectReplay(prefix, expiredWithCommand, 'EVENT_DATA_INVALID');
  });

  test(`AT-106(a): ${kind} returns its actual recorded row before current state and host checks`, async t => {
    const f = await createRelayFixture(t), intentId = await pending(f, `twice-${kind}`);
    const op = await operator(t, f);
    if (kind === 'RELEASED') await op.handle.record({ intentId, kind: 'HELD', commandId: 'prepare', reason: 'operator' });
    const input = { intentId, kind, commandId: 'repeat', reason: 'operator',
      ...(kind === 'RESCHEDULED' ? { expiresAt: f.clock.now() + 120_000 } : {}) };
    const first = await op.handle.record(input), original = assertRecordedOnce(f, input, first);
    const before = bytes(f), counts = op.counts(), position = f.state().events.findIndex(event => event.id === original.id);
    const repeated = await op.handle.record(input);
    assert.equal(repeated.alreadyRecorded, true);
    assert.deepEqual([repeated.eventId, repeated.position, repeated.seq], [original.id, position, original.data.seq]);
    assert.deepEqual(op.counts(), counts, 'record lookup calls neither signer nor host');
    assert.deepEqual(bytes(f), before);
    assertRecordedOnce(f, input, first);
  });
}

test('AT-105(e-f,g): duplicate event ids refuse a stale toggle or a changed kind, while a command id can be reused on another intent', async t => {
  const f = await createRelayFixture(t), intentId = await pending(f, 'duplicate'), op = await operator(t, f);
  const input = { intentId, kind: 'HELD', commandId: 'shared', reason: 'operator' };
  const first = await op.handle.record(input), original = assertRecordedOnce(f, input, first);
  await op.handle.record({ intentId, kind: 'RELEASED', commandId: 'release', reason: 'operator' });
  const prefix = f.state().events, seq = f.state().relays.get(intentId).seq + 1;
  for (const kind of ['HELD', 'CANCELLED']) {
    rejectReplay(prefix, await signedLike(f, prefix, original, { data: { seq, kind } }), 'EVENT_ID_DUPLICATE');
  }
  const fresh = await signedLike(f, prefix, original, { id: relayCommandRowId(intentId, 'fresh'),
    data: { seq, commandId: 'fresh' } });
  assert.equal(core.replay([...prefix, fresh]).status, 'ACCEPTED', 'a new command id permits a new hold');
  const secondIntent = await pending(f, 'different-intent');
  const second = await op.handle.record({ ...input, intentId: secondIntent });
  assert.notEqual(second.eventId, first.eventId);
  assert.equal(commandRows(f, intentId, 'shared').length, 1);
  assert.equal(commandRows(f, secondIntent, 'shared').length, 1);
  assert.equal(core.replay(f.state().events).status, 'ACCEPTED');
});

test('AT-105(i): a real relay command id remains occupied after an actual checkpoint snapshot resume', async t => {
  const f = await createRelayFixture(t), intentId = await pending(f, 'snapshot'), op = await operator(t, f);
  const input = { intentId, kind: 'HELD', commandId: 'before-snapshot', reason: 'operator' };
  const first = await op.handle.record(input), original = assertRecordedOnce(f, input, first);
  await op.handle.record({ intentId, kind: 'RELEASED', commandId: 'later-release', reason: 'operator' });
  await op.handle.close();
  await f.owner.checkpoint();
  await f.owner.flush();
  f.owner.close();
  const store = openHistoryStore(f.local.historyFile, { trust: 'CHECKPOINT_RESUME', witness: false });
  t.after(() => store.close());
  assert.equal(store.loadedBy(), 'CHECKPOINT_RESUME', 'this is actual snapshot reuse, not a full replay labelled resume');
  const state = store.state();
  const full = core.replay(state.events);
  assert.equal(full.status, 'ACCEPTED');
  assert.deepEqual(state.relays.get(intentId), full.state.relays.get(intentId), 'resumed real relay metadata equals full replay');
  assert.equal(core.stateRootOf(state).root, core.stateRootOf(full.state).root);
  assert.equal(core.projectionHeadAt(state, state.head.position), core.projectionHeadAt(full.state, full.state.head.position),
    'the canonical current projection agrees; historical projection caches may remain sparse after resume');
  assert.equal(state.eventPositionsById.get(original.id), state.events.findIndex(event => event.id === original.id));
  const stale = await signedLike(f, state.events, original, { data: { seq: state.relays.get(intentId).seq + 1 } });
  const before = bytes(f);
  assert.throws(() => store.append(stale), error => error.code === 'EVENT_ID_DUPLICATE');
  assert.deepEqual(bytes(f), before, 'refusing the repeated signed command leaves actual history bytes unchanged');
  const fresh = await signedLike(f, store.state().events, original, {
    id: relayCommandRowId(intentId, 'after-snapshot'), data: { seq: state.relays.get(intentId).seq + 1, commandId: 'after-snapshot' },
  });
  store.append(fresh);
  assert.equal(store.state().events.at(-1).id, fresh.id, 'a genuinely new command still appends after the duplicate refusal');
});

for (const [firstKind, nextKind, expectedHeld] of [['HELD', 'RELEASED', false], ['RELEASED', 'HELD', true]]) {
  test(`AT-106(b): a stale ${firstKind} repeat preserves the later ${nextKind}`, async t => {
    const f = await createRelayFixture(t), intentId = await pending(f, `toggle-${firstKind}`), op = await operator(t, f);
    if (firstKind === 'RELEASED') await op.handle.record({ intentId, kind: 'HELD', commandId: 'prepare', reason: 'operator' });
    const input = { intentId, kind: firstKind, commandId: 'original', reason: 'operator' };
    const first = await op.handle.record(input);
    await op.handle.record({ intentId, kind: nextKind, commandId: 'later', reason: 'operator' });
    const before = bytes(f), counts = op.counts();
    assert.equal((await op.handle.record(input)).alreadyRecorded, true);
    assert.equal(f.state().relays.get(intentId).held, expectedHeld);
    assert.deepEqual(bytes(f), before);
    assert.deepEqual(op.counts(), counts);
    assertRecordedOnce(f, input, first);
  });
}

test('AT-106(b,g): the command id, not the current deadline, decides whether a reschedule is a repeat', async t => {
  const f = await createRelayFixture(t), intentId = await pending(f, 'reschedule'), op = await operator(t, f);
  const t1 = f.clock.now() + 120_000, t2 = f.clock.now() + 180_000;
  const input = { intentId, kind: 'RESCHEDULED', commandId: 'original', reason: 'operator', expiresAt: t1 };
  const first = await op.handle.record(input);
  await op.handle.record({ ...input, commandId: 'later', expiresAt: t2 });
  const before = bytes(f), counts = op.counts();
  assert.equal((await op.handle.record(input)).alreadyRecorded, true);
  assert.equal(f.state().relays.get(intentId).expiresAt, t2);
  await assert.rejects(op.handle.record({ ...input, expiresAt: t2 }), reason('RELAY_COMMAND_ID_REUSED'));
  assert.deepEqual(op.counts(), counts);
  assert.deepEqual(bytes(f), before);
  assertRecordedOnce(f, input, first);
});

test('AT-106(c,g): lookup distinguishes exact content from another kind or reason even after cancellation', async t => {
  const f = await createRelayFixture(t), intentId = await pending(f, 'closed'), op = await operator(t, f);
  const input = { intentId, kind: 'HELD', commandId: 'original', reason: 'operator' };
  const first = await op.handle.record(input);
  await op.handle.record({ intentId, kind: 'CANCELLED', commandId: 'cancel', reason: 'operator' });
  const before = bytes(f), counts = op.counts();
  assert.equal((await op.handle.record(input)).alreadyRecorded, true);
  for (const changed of [{ ...input, kind: 'CANCELLED' }, { ...input, reason: 'different' }]) {
    await assert.rejects(op.handle.record(changed), error => reason('RELAY_COMMAND_ID_REUSED')(error)
      && error.detail.eventId === first.eventId && Number.isSafeInteger(error.detail.position));
  }
  assert.deepEqual(op.counts(), counts, 'content reuse is refused before closed-chain/signing/host checks');
  assert.deepEqual(bytes(f), before);
  assertRecordedOnce(f, input, first);
});

test('AT-106(e): an exact recorded command is found before the later signed storage recovery check', async t => {
  const f = await createRelayFixture(t), intentId = await pending(f, 'recovered'), op = await operator(t, f);
  const input = { intentId, kind: 'HELD', commandId: 'original', reason: 'operator' };
  const first = await op.handle.record(input);
  await f.owner.advanceStorageGeneration({ slot: f.storageBinding.slot, storageId: f.storageBinding.id,
    generationId: '0x' + randomBytes(32).toString('hex'), reason: 'retry-lookup-control' });
  const before = bytes(f), counts = op.counts();
  assert.equal((await op.handle.record(input)).alreadyRecorded, true);
  assert.deepEqual(op.counts(), counts);
  assert.deepEqual(bytes(f), before);
  assertRecordedOnce(f, input, first);
});

test('AT-106(d): a recorded command is found before actual dispatch evidence in the signed history', async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending('dispatched'), intentId = seeded.intentId;
  const op = await operator(t, f), input = { intentId, kind: 'HELD', commandId: 'original', reason: 'operator' };
  const first = await op.handle.record(input);
  await op.handle.record({ intentId, kind: 'RELEASED', commandId: 'release-before-send', reason: 'operator' });
  const sent = await seeded.shared.run(seeded.op, f.adapter(), hooksWith(async (_context, relay) => {
    await relay.recordRelayResult(f.resultInput(intentId));
    return { status: 'READY' };
  }));
  assert.equal(sent.invocation?.status, 'SUBMITTED', JSON.stringify(sent));
  assert.equal(f.state().intentConsumptions.has(intentId), true, 'actual dispatch consumption was appended');
  const before = bytes(f), counts = op.counts(), repeated = await op.handle.record(input);
  assert.equal(repeated.alreadyRecorded, true);
  assert.equal(repeated.eventId, first.eventId);
  assert.deepEqual(op.counts(), counts);
  assert.deepEqual(bytes(f), before);
});

test('AT-106(i), R4-N3: an ordinary signed event can occupy an operator-derived id; collision refuses and a fresh id works', async t => {
  const f = await createRelayFixture(t), intentId = await pending(f, 'ordinary-collision'), op = await operator(t, f);
  const input = { intentId, kind: 'HELD', commandId: 'predictable', reason: 'operator' };
  const id = relayCommandRowId(intentId, input.commandId);
  const occupied = await f.signedOrdinaryEvent({ eventId: id });
  const store = openHistoryStore(f.local.historyFile, { witness: false });
  try { store.append(occupied); } finally { store.close(); }
  assert.equal(occupied.id, id);
  assert.equal(f.state().events.find(event => event.id === id).type, 'REQUEST_REFUSED');
  const before = bytes(f), counts = op.counts();
  await assert.rejects(op.handle.record(input), error => reason('RELAY_COMMAND_ID_REUSED')(error)
    && error.detail.eventId === id && Number.isSafeInteger(error.detail.position));
  assert.deepEqual(bytes(f), before);
  assert.deepEqual(op.counts(), counts);
  const fresh = await op.handle.record({ ...input, commandId: 'another-decision' });
  assert.notEqual(fresh.eventId, id, 'choose another command id; no exclusive namespace is assumed');
});

test('AT-105(j), AT-115(j): command state stays bounded and a recorded command is found even on a full chain', async t => {
  const f = await createRelayFixture(t), intentId = await pending(f, 'bounded-command-state'), op = await operator(t, f);
  await op.handle.record({ intentId, kind: 'HELD', commandId: 'decision:1', reason: 'operator' });
  const initialRecords = core.stateRecordsOf(f.state()), initialCount = initialRecords.length;
  for (let i = 2; i <= 200; i++) {
    await op.handle.record({ intentId, kind: i % 2 === 0 ? 'RELEASED' : 'HELD', commandId: `decision:${i}`, reason: 'operator' });
  }
  const state = f.state(), records = core.stateRecordsOf(state);
  assert.equal(state.relays.size, 1);
  assert.equal(state.relays.get(intentId).seq, 200);
  assert.equal(records.filter(record => record.kind === 'relay').length, 1);
  const beforeByKey = new Map(initialRecords.map(record => [record.kind + '\0' + record.key, record]));
  const afterByKey = new Map(records.map(record => [record.kind + '\0' + record.key, record]));
  const kinds = [...new Set([...initialRecords, ...records].map(record => record.kind))];
  const examples = values => values.length <= 6 ? values : [...values.slice(0, 3), ...values.slice(-3)];
  const kindDeltas = kinds.map(kind => {
    const before = initialRecords.filter(record => record.kind === kind), after = records.filter(record => record.kind === kind);
    const added = after.filter(record => !beforeByKey.has(kind + '\0' + record.key)).map(record => record.key);
    const removed = before.filter(record => !afterByKey.has(kind + '\0' + record.key)).map(record => record.key);
    const changed = after.filter(record => {
      const previous = beforeByKey.get(kind + '\0' + record.key);
      return previous !== undefined && hashCanonical(previous.record, 'sha256') !== hashCanonical(record.record, 'sha256');
    }).map(record => record.key);
    return { kind, before: before.length, after: after.length, addedCount: added.length, removedCount: removed.length,
      changedCount: changed.length, exampleAddedKeys: examples(added), exampleRemovedKeys: examples(removed), exampleChangedKeys: examples(changed) };
  });
  t.diagnostic('AT105J_RECORD_DELTAS ' + JSON.stringify({ afterOne: initialCount, afterTwoHundred: records.length,
    literalTotalCountOraclePass: records.length === initialCount, kindDeltas }));
  assert.equal(state.events.filter(event => event.type === 'RELAY_COMPENSATION_RECORDED' && event.data.intentId === intentId).length, 200);
  for (let i = 201; i <= 250; i++) {
    await op.handle.record({ intentId, kind: i % 2 === 0 ? 'RELEASED' : 'HELD', commandId: `decision:${i}`, reason: 'operator' });
  }
  const before = bytes(f), counts = op.counts();
  assert.equal((await op.handle.record({ intentId, kind: 'HELD', commandId: 'decision:1', reason: 'operator' })).alreadyRecorded, true);
  await assert.rejects(op.handle.record({ intentId, kind: 'HELD', commandId: 'beyond-full', reason: 'operator' }), reason('RELAY_CHAIN_FULL'));
  assert.deepEqual(bytes(f), before);
  assert.deepEqual(op.counts(), counts);
  t.diagnostic('AT115J_FULL_CHAIN_CHECK ' + JSON.stringify({ seq: f.state().relays.get(intentId).seq,
    alreadyRecordedBeforeFullCheck: true, newCommandRefused: 'RELAY_CHAIN_FULL', signerAndHostCountsUnchanged: true }));
  // Accepted E-02 / Review 20261111T052403Z: ordinary event leaves grow;
  // command-specific/non-event keys and counts remain bounded after 200 rows.
  const nonEventKeys = values => values.filter(record => record.kind !== 'event')
    .map(record => record.kind + '\0' + record.key).sort();
  assert.deepEqual(nonEventKeys(records), nonEventKeys(initialRecords),
    'the exact non-event kind/key set and count stay equal to after one command');
  assert.equal(records.length - initialCount, 199, 'total growth is exactly 199 ordinary event leaves');
  assert.equal(records.filter(record => record.kind === 'event').length
    - initialRecords.filter(record => record.kind === 'event').length, 199);
});

test('AT-107(f): connector intent, ANCHORED and EXPIRED rows use generated ids without the operator relay prefix', async t => {
  const samples = [];
  for (let i = 0; i < 2; i++) {
    const f = await createRelayFixture(t), pending = await f.seedPending('same-logical-intent');
    await pending.shared.run(pending.op, f.adapter(), hooksWith(async (_context, relay) => {
      await relay.recordRelayResult(f.resultInput(pending.intentId));
      return { status: 'NOT_DISPATCHED', reason: 'FIXTURE_ANCHORED' };
    }));
    const overdue = await f.seedOverdue('same-logical-expiry');
    await overdue.shared.run(overdue.op, f.adapter(), hooksWith(async (_context, relay) => {
      await relay.recordRelayExpired({ intentId: overdue.intentId });
      return { status: 'NOT_DISPATCHED', reason: 'FIXTURE_EXPIRED' };
    }));
    const events = f.state().events;
    const ids = [events.find(event => event.type === 'RELAY_INTENT_RECORDED' && event.data.intentId === pending.intentId)?.id,
      events.find(event => event.type === 'RELAY_RESULT_RECORDED' && event.data.intentId === pending.intentId)?.id,
      events.find(event => event.type === 'RELAY_COMPENSATION_RECORDED' && event.data.intentId === overdue.intentId && event.data.kind === 'EXPIRED')?.id];
    for (const id of ids) { assert.equal(typeof id, 'string'); assert.equal(id.startsWith('relay:'), false); }
    samples.push(ids);
  }
  for (let i = 0; i < 3; i++) assert.notEqual(samples[0][i], samples[1][i]);
});

test('AT-106(f): policy rotation does not make the signing session part of command content', async t => {
  const f = await createRelayFixture(t), intentId = await pending(f, 'policy'), originalOperator = await operator(t, f);
  const input = { intentId, kind: 'HELD', commandId: 'original', reason: 'operator' };
  const first = await originalOperator.handle.record(input);
  const pair = generateKeyPair('ed25519', 'key:operator-two'), session = 'session:operator-two';
  await f.owner.createAgent({ id: 'operator-two' });
  await f.owner.admitRuntime({ agent: 'operator-two', session, epoch: 1, key: pair.keyId,
    credential: pair.credential, expiresAt: f.clock.now() + 1_000_000 });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: session, reason: 'rotation' });
  const newOperator = await operator(t, f, { session, signHash: signHashWith(pair) });
  const before = bytes(f), oldCounts = originalOperator.counts(), newCounts = newOperator.counts();
  for (const handle of [originalOperator.handle, newOperator.handle]) {
    const repeated = await handle.record(input);
    assert.equal(repeated.alreadyRecorded, true);
    assert.equal(repeated.eventId, first.eventId);
  }
  assert.deepEqual(originalOperator.counts(), oldCounts);
  assert.deepEqual(newOperator.counts(), newCounts);
  assert.deepEqual(bytes(f), before);
  await assert.rejects(originalOperator.handle.record({ ...input, commandId: 'new-decision', kind: 'RELEASED' }), reason('RELAY_SIGNER'));
  assert.deepEqual(originalOperator.counts(), oldCounts, 'wrong-policy new command refuses before signing');
});

test('AT-115(f,j): an expired session and a passed deadline do not hide an already-recorded command', async t => {
  const f = await createRelayFixture(t), intentId = await pending(f, 'expired-session'), op = await operator(t, f);
  const input = { intentId, kind: 'RESCHEDULED', commandId: 'original', reason: 'operator', expiresAt: f.clock.now() + 120_000 };
  const first = await op.handle.record(input);
  const session = f.state().runtimeSessions.get(f.operatorSigner.session);
  assert.equal(typeof session.expiresAt, 'number');
  f.clock.set(Math.max(session.expiresAt, input.expiresAt) + 1);
  const reopened = await operator(t, f), before = bytes(f), counts = reopened.counts();
  const repeated = await reopened.handle.record(input);
  assert.equal(repeated.alreadyRecorded, true);
  assert.equal(repeated.eventId, first.eventId);
  assert.deepEqual(reopened.counts(), counts);
  assert.deepEqual(bytes(f), before);
  await assert.rejects(reopened.handle.record({ intentId, kind: 'CANCELLED', commandId: 'new-decision', reason: 'operator' }),
    error => error.mayHaveCommitted === false);
  assert.deepEqual(reopened.counts(), counts, 'a new command from the expired session signs nothing');
});

for (const peerKind of ['HELD', 'CANCELLED']) {
  test(`AT-106(h): a peer ${peerKind} at the same command id wins one physical append`, { timeout: 20_000 }, async t => {
    const f = await createRelayFixture(t), intentId = await pending(f, `peer-${peerKind}`);
    let release, entered;
    const gate = new Promise(resolve => { release = resolve; });
    const signing = new Promise(resolve => { entered = resolve; });
    t.after(() => release());
    const slow = await operator(t, f, { session: f.operatorSigner.session,
      async signHash(hash) { entered(); await gate; return f.operatorSigner.signHash(hash); } });
    const peer = await operator(t, f);
    const input = { intentId, kind: 'HELD', commandId: 'shared', reason: 'operator' };
    const stale = slow.handle.record(input).then(value => ({ value }), error => ({ error }));
    await Promise.race([signing, stale.then(value => assert.fail(`write settled before SIGN gate: ${JSON.stringify(value)}`))]);
    let landed;
    try { landed = await peer.handle.record({ ...input, kind: peerKind }); } finally { release(); }
    const originalFailure = await stale;
    assert.equal(originalFailure.error?.code, 'HISTORY_CONFLICT');
    assert.equal(originalFailure.error?.mayHaveCommitted, false);
    const before = bytes(f), counts = slow.counts();
    if (peerKind === 'HELD') {
      const retry = await slow.handle.record(input);
      assert.equal(retry.alreadyRecorded, true);
      assert.equal(retry.eventId, landed.eventId);
    } else {
      await assert.rejects(slow.handle.record(input), reason('RELAY_COMMAND_ID_REUSED'));
    }
    assert.deepEqual(slow.counts(), counts, 'the explicit retry is a lookup, not a second signature');
    assert.deepEqual(bytes(f), before);
    assert.equal(commandRows(f, intentId, 'shared').length, 1);
    assert.equal(commandRows(f, intentId, 'shared')[0].data.kind, peerKind);
  });
}


// E-02's accepted non-event oracle also survives an actual checkpoint resume,
// independently of the full-chain lookup control above.
test('AT-105(j) checkpoint control: 200 real commands preserve bounded non-event keys after actual snapshot resume', async t => {
  const f = await createRelayFixture(t), intentId = await pending(f, 'non-event-command-state'), op = await operator(t, f);
  await op.handle.record({ intentId, kind: 'HELD', commandId: 'non-event:1', reason: 'operator' });
  const before = core.stateRecordsOf(f.state()).filter(record => record.kind !== 'event');
  const keysByKind = records => Object.fromEntries([...new Set(records.map(record => record.kind))].sort().map(kind =>
    [kind, records.filter(record => record.kind === kind).map(record => record.key).sort()]));
  for (let i = 2; i <= 200; i++) {
    await op.handle.record({ intentId, kind: i % 2 === 0 ? 'RELEASED' : 'HELD', commandId: `non-event:${i}`, reason: 'operator' });
  }
  const state = f.state(), after = core.stateRecordsOf(state).filter(record => record.kind !== 'event');
  assert.deepEqual(keysByKind(after), keysByKind(before), 'all non-event record kinds, counts and exact keys remain constant');
  assert.equal(after.filter(record => record.kind === 'relay').length, 1);
  assert.equal(state.relays.get(intentId).seq, 200);
  assert.equal(state.events.filter(event => event.type === 'RELAY_COMPENSATION_RECORDED' && event.data.intentId === intentId).length, 200);
  await op.handle.close();
  await f.owner.checkpoint();
  await f.owner.flush();
  await f.owner.close();
  const resumed = openHistoryStore(f.local.historyFile, { trust: 'CHECKPOINT_RESUME', witness: false });
  t.after(() => resumed.close());
  assert.equal(resumed.loadedBy(), 'CHECKPOINT_RESUME', 'a real persisted snapshot is reused');
  const resumedState = resumed.state(), resumedRecords = core.stateRecordsOf(resumedState).filter(record => record.kind !== 'event');
  assert.deepEqual(keysByKind(resumedRecords), keysByKind(before), 'snapshot resume adds no command-specific non-event kind or key');
  assert.deepEqual(resumedRecords, after, 'the complete persisted non-event records match the actual 200-command state');
  assert.equal(resumedState.relays.get(intentId).seq, 200);
  assert.equal(resumedRecords.filter(record => record.kind === 'relay').length, 1);
  assert.equal(resumedState.events.filter(event => event.type === 'RELAY_COMPENSATION_RECORDED' && event.data.intentId === intentId).length, 200);
  const replayed = core.replay(resumedState.events);
  assert.equal(replayed.status, 'ACCEPTED');
  assert.equal(core.stateRootOf(resumedState).root, core.stateRootOf(replayed.state).root);
  assert.deepEqual(resumedState.relays.get(intentId), replayed.state.relays.get(intentId));
  t.diagnostic('AT105J_NON_EVENT_CONTROL ' + JSON.stringify({ afterOne: before.length, afterTwoHundred: after.length,
    afterActualResume: resumedRecords.length, loadedBy: resumed.loadedBy(),
    kinds: Object.entries(keysByKind(after)).map(([kind, keys]) => ({ kind, count: keys.length })), exactNonEventKeysUnchanged: true }));
});
