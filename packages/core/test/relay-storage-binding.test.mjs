import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { createRelayFixture, signedRelayRow } from './support/relay-fixture.mjs';
import { configuration } from '../src/owner.ts';
import { openHistoryStore, openRelayOperator } from '../src/store.ts';
import { relayWrites } from '../src/session-writes.ts';
import { withCompleteValidation } from '../src/h2-boundaries.ts';
import { replay, stateRecordsOf, stateRootOf } from '../src/index.ts';
import { rebuildReplayState } from '../src/state-rebuild.ts';
import { loadOwnerKeyFile, ownerKeyPathFor } from '../src/signer.ts';
import { setH2AwaitHook } from './support/seams-live.mjs';

const id = (digit) => `0x${digit.repeat(64)}`;
const denied = (reason) => (error) => error?.code === 'TRANSITION_REJECTED' && error.detail?.reason === reason;
const bytes = (f) => readFileSync(f.local.historyFile);
const onlyChain = (f) => {
  const entries = [...f.state().relays];
  assert.equal(entries.length, 1);
  return { intentId: entries[0][0], chain: entries[0][1] };
};

/** Direct internal writer coverage. This is not another admission or row builder. */
function writers(t, f, { identity = f.connectorSigner, binding = f.storageBinding, signHash = identity.signHash } = {}) {
  const config = configuration(f.local);
  const store = openHistoryStore(config.historyFile, { witness: false });
  t.after(() => store.close());
  const session = store.state().runtimeSessions.get(identity.session);
  assert.ok(session, 'the fixture admitted this exact signer session');
  const native = relayWrites(store, config, identity.session, session, signHash, undefined, binding);
  return {
    intent: (input) => withCompleteValidation(store, () => native.intent(input)),
    result: (input) => withCompleteValidation(store, () => native.result(input)),
    compensation: (input, host) => withCompleteValidation(store, () => native.compensation(input, host)),
  };
}

async function recover(f, { storageId = f.storageBinding.id, slot = f.storageBinding.slot, rebind } = {}) {
  return f.owner.advanceStorageGeneration({ slot, storageId, reason: 'relay storage boundary control', ...(rebind === undefined ? {} : { rebind }) });
}

async function operatorFor(t, f, host = () => true) {
  const operator = await openRelayOperator({ ...f.local, ...f.operatorSigner, storageBinding: f.storageBinding }, { dispatchNotStarted: host });
  t.after(() => operator.close());
  return operator;
}

test('AT-108(a,i,j): signed storage binds a real chain; recovery preserves its record and moves only its derived index', async (t) => {
  const f = await createRelayFixture(t);
  await f.seedPending('bound');
  const { intentId, chain } = onlyChain(f);
  assert.equal(chain.storageId, f.storageBinding.id);
  assert.equal(f.state().relayOpen.has(intentId), true);
  const record = structuredClone(chain), before = f.owner.exportHistory();
  await recover(f);
  const current = f.state();
  assert.deepEqual(current.relays.get(intentId), record, 'recovery never rewrites the signed relay record');
  assert.equal(current.relayOpen.has(intentId), false);
  assert.equal(current.relayRecovered.has(intentId), true);
  const full = replay(f.owner.exportHistory());
  assert.equal(full.status, 'ACCEPTED', JSON.stringify(full));
  assert.deepEqual([...full.state.relayRecovered], [...current.relayRecovered]);
  const rebuilt = rebuildReplayState(stateRecordsOf(full.state), f.owner.exportHistory());
  assert.deepEqual([...rebuilt.relayOpen], [...full.state.relayOpen]);
  assert.deepEqual([...rebuilt.relayRecovered], [...full.state.relayRecovered]);
  assert.equal(stateRootOf(rebuilt).root, stateRootOf(full.state).root);
  assert.deepEqual(f.owner.exportHistory().slice(0, before.length), before, 'older rows remain unchanged and accepted');
});

test('AT-108(h): recovery of a separately bound storage does not freeze this chain', async (t) => {
  const f = await createRelayFixture(t);
  await f.seedPending('other-storage');
  const { intentId } = onlyChain(f);
  await recover(f, { storageId: id('b'), slot: 'other-attempts' });
  assert.equal(f.state().relayOpen.has(intentId), true);
  assert.equal(f.state().relayRecovered.has(intentId), false);
  const operator = writers(t, f, { identity: f.operatorSigner });
  const result = await operator.compensation({ intentId, kind: 'CANCELLED', reason: 'test', commandId: 'other-storage-cancel' }, () => {});
  assert.equal(f.state().relays.get(intentId).lastEventId, result.eventId);
  assert.equal(f.state().relays.get(intentId).status, 'CANCELLED');
});

for (const kind of ['EXPIRED', 'CANCELLED', 'RESCHEDULED', 'HELD', 'RELEASED']) {
  test(`AT-109(a): recovered chain refuses real ${kind} before signing or consulting the host`, async (t) => {
    const f = await createRelayFixture(t);
    await f.seedPending(`recovered-${kind}`);
    const { intentId } = onlyChain(f);
    await recover(f);
    let signs = 0, checks = 0;
    const identity = kind === 'EXPIRED' ? f.connectorSigner : f.operatorSigner;
    const write = writers(t, f, { identity, signHash(hash) { signs++; return identity.signHash(hash); } });
    const before = bytes(f);
    const input = { intentId, kind, reason: kind === 'EXPIRED' ? 'deadline' : 'test', ...(kind === 'EXPIRED' ? {} : { commandId: `recover-${kind}` }), ...(kind === 'RESCHEDULED' ? { expiresAt: f.clock.now() + 10_000 } : {}) };
    await assert.rejects(write.compensation(input, () => { checks++; }), denied('RELAY_STORAGE_RECOVERED'));
    assert.equal(signs, 0); assert.equal(checks, 0);
    assert.deepEqual(bytes(f), before);
  });
}

test('AT-109(a): an ANCHORED result on a recovered chain refuses before signing', async (t) => {
  const f = await createRelayFixture(t);
  await f.seedPending('recovered-result');
  const { intentId } = onlyChain(f);
  await recover(f);
  let signs = 0;
  const write = writers(t, f, { signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } });
  const before = bytes(f);
  await assert.rejects(write.result(f.resultInput(intentId)), denied('RELAY_STORAGE_RECOVERED'));
  assert.equal(signs, 0); assert.deepEqual(bytes(f), before);
});

test('AT-109(b): another active storage binding cannot extend a real chain', async (t) => {
  const f = await createRelayFixture(t);
  await f.seedPending('wrong-binding');
  const { intentId } = onlyChain(f), binding = { id: id('c'), slot: 'second-attempts' };
  await recover(f, { storageId: binding.id, slot: binding.slot });
  let signs = 0, checks = 0;
  const write = writers(t, f, { identity: f.operatorSigner, binding, signHash(hash) { signs++; return f.operatorSigner.signHash(hash); } });
  const before = bytes(f);
  await assert.rejects(write.compensation({ intentId, kind: 'CANCELLED', reason: 'test', commandId: 'wrong-storage' }, () => { checks++; }), denied('RELAY_STORAGE_MISMATCH'));
  assert.equal(signs, 0); assert.equal(checks, 0); assert.deepEqual(bytes(f), before);
});

test('AT-109(d): a host throw is shielded and cannot contribute fields or authority to the error', async (t) => {
  const f = await createRelayFixture(t);
  await f.seedPending('host-throw');
  const { intentId } = onlyChain(f);
  const before = bytes(f), secret = 'host-value-must-not-escape';
  const operator = await operatorFor(t, f, () => { throw { code: 'STORAGE_UNAVAILABLE', reason: 'GENERATION_MISMATCH', secret }; });
  await assert.rejects(operator.record({ intentId, kind: 'CANCELLED', reason: 'test', commandId: 'host-throw' }), (error) => {
    assert.equal(error.code, 'TRANSITION_REJECTED');
    assert.equal(error.detail.reason, 'HOST_PRECONDITION_REFUSED');
    assert.equal(error.detail.hostCode, 'STORAGE_UNAVAILABLE');
    assert.equal(JSON.stringify(error).includes(secret), false);
    assert.equal(JSON.stringify(error).includes('GENERATION_MISMATCH'), false);
    return true;
  });
  assert.deepEqual(bytes(f), before);
});

test('AT-109(e): the locked host receives latest signed generation and exact declared terms once', async (t) => {
  const f = await createRelayFixture(t);
  await f.seedPending('host-facts');
  const { intentId } = onlyChain(f);
  const expected = f.state(), terms = expected.intentDeclarations.get(intentId).data.termsCommitment;
  let calls = 0;
  const operator = await operatorFor(t, f, (selected, facts) => {
    calls++;
    assert.equal(selected, intentId);
    assert.equal(Object.isFrozen(facts), true);
    assert.equal(Object.isFrozen(facts.storage), true);
    assert.equal(facts.storage.record.generationId, expected.storageGenerations.get(f.storageBinding.id).generationId);
    assert.equal(facts.termsCommitment, terms);
    return true;
  });
  const result = await operator.record({ intentId, kind: 'HELD', reason: 'test', commandId: 'host-facts' });
  assert.equal(calls, 1);
  assert.equal(f.state().relays.get(intentId).lastEventId, result.eventId);
});

test('AT-109(f): recovery while operator SIGN is parked conflicts before the host check and appends no row', { timeout: 15_000 }, async (t) => {
  const f = await createRelayFixture(t);
  await f.seedPending('sign-recovery');
  const { intentId } = onlyChain(f), entered = Promise.withResolvers(), release = Promise.withResolvers();
  let calls = 0;
  const write = writers(t, f, { identity: f.operatorSigner, async signHash(hash) { entered.resolve(); await release.promise; return f.operatorSigner.signHash(hash); } });
  const pending = write.compensation({ intentId, kind: 'HELD', reason: 'test', commandId: 'sign-recovery' }, () => { calls++; });
  const rejected = assert.rejects(pending, (error) => error?.code === 'HISTORY_CONFLICT');
  await entered.promise;
  await recover(f);
  const afterRecovery = bytes(f);
  release.resolve();
  await rejected;
  assert.equal(calls, 0); assert.deepEqual(bytes(f), afterRecovery);
  assert.equal(f.state().relays.get(intentId).held, false);
});

test('AT-113 Core: a parked old run cannot write for a replacement admission after an accepted rollback', { timeout: 15_000 }, async (t) => {
  const f = await createRelayFixture(t), operation = f.operation('replaced-admission');
  const beforeAdmission = bytes(f), entered = Promise.withResolvers(), release = Promise.withResolvers();
  const old = await f.openShared(), failures = [];
  const pending = old.run(operation, f.adapter(), {
    resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke(_context, relay) {
      entered.resolve(); await release.promise;
      for (const [method, input] of [
        ['recordRelayIntent', f.intentInput(operation.intentId)],
        ['recordRelayResult', f.resultInput(operation.intentId)],
      ]) {
        try { await relay[method](input); failures.push({ unexpectedSuccess: method }); }
        catch (error) { failures.push({ code: error.code, reason: error.detail?.reason }); }
      }
      return { status: 'NOT_DISPATCHED', reason: 'OLD_ADMISSION_CONTROL' };
    },
  });
  await entered.promise;
  writeFileSync(f.local.historyFile, beforeAdmission);
  const ownerSigner = loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile));
  const accepted = openHistoryStore(f.local.historyFile, { acceptRollback: true, signer: ownerSigner, witness: false });
  accepted.close();
  // A fresh signed head makes the replacement admission distinct even with a deterministic test clock.
  await f.owner.createRole({ id: 'after-accepted-rollback' });
  const fresh = await f.openShared();
  const freshResult = await fresh.run(operation, f.adapter(), {
    resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke(_context, relay) {
      await relay.recordRelayIntent(f.intentInput(operation.intentId));
      return { status: 'NOT_DISPATCHED', reason: 'NEW_ADMISSION_CONTROL' };
    },
  });
  assert.equal(freshResult.reason, 'NEW_ADMISSION_CONTROL');
  const replacement = structuredClone(f.state().relays.get(operation.intentId)), beforeOldStep = bytes(f), signsBeforeOldStep = f.signs();
  assert.ok(replacement); assert.equal(replacement.status, 'PENDING');
  release.resolve(); await pending;
  assert.deepEqual(failures, [
    { code: 'TRANSITION_REJECTED', reason: 'RELAY_ADMISSION' },
    { code: 'TRANSITION_REJECTED', reason: 'RELAY_ADMISSION' },
  ]);
  assert.deepEqual(f.state().relays.get(operation.intentId), replacement);
  assert.equal(f.signs(), signsBeforeOldStep, 'neither old step signs for the replacement admission');
  assert.deepEqual(bytes(f), beforeOldStep, 'old steps do not append to the new chain');
});

test('AT-108(d,e): admission exactly at the signed recovery head is rejected; an admission after that event can register', async (t) => {
  const f = await createRelayFixture(t), operation = f.operation('equal-recovery-head');
  const shared = await f.openShared();
  let reached = false, completed = false, hookFailure;
  const run = await shared.run(operation, f.adapter(), {
    resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke(context, relay) {
      reached = true;
      try {
        await recover(f);
        const generation = f.state().storageGenerations.get(f.storageBinding.id);
        assert.equal(generation.recoveryHeadPosition, context.admissionHead.position, 'the real admission is the last event before recovery');
        assert.equal(generation.eventPosition, context.admissionHead.position + 1, 'recovery event position remains a separate field');
        const prefix = f.events();
        const signed = await signedRelayRow({ type: 'RELAY_INTENT_RECORDED', events: prefix,
          sessionId: f.connectorSigner.session, signHash: f.connectorSigner.signHash, eventId: 'vector:recovery:equality',
          data: { ...f.intentInput(operation.intentId), storageId: f.storageBinding.id,
            admissionEventId: context.admissionEventId,
            durableAdmissionHead: { hash: context.admissionHead.hash, position: context.admissionHead.position } } });
        const refused = replay([...prefix, signed]);
        assert.equal(refused.status, 'REJECTED'); assert.match(refused.reason, /^RELAY_STORAGE_RECOVERED(?::|$)/);
        const before = bytes(f);
        await assert.rejects(relay.recordRelayIntent(f.intentInput(operation.intentId)), denied('RELAY_STORAGE_RECOVERED'));
        assert.deepEqual(bytes(f), before);
        completed = true;
        return { status: 'NOT_DISPATCHED', reason: 'RECOVERY_EQUALITY_CONTROL' };
      } catch (error) { hookFailure = error; throw error; }
    },
  });
  if (hookFailure !== undefined) throw hookFailure;
  assert.equal(reached, true);
  assert.equal(completed, true); assert.equal(run.reason, 'RECOVERY_EQUALITY_CONTROL');
  assert.equal(f.state().relays.has(operation.intentId), false);
  await f.seedPending('post-recovery-admission');
  const { intentId, chain } = onlyChain(f), state = f.state();
  assert.ok(state.intentAdmissions.get(intentId).admissionHead.position > state.storageGenerations.get(f.storageBinding.id).eventPosition);
  assert.equal(chain.storageId, f.storageBinding.id);
  assert.equal(state.relayOpen.has(intentId), true);
});

for (const rebind of [false, true]) {
  for (const kind of ['EXPIRED', 'CANCELLED', 'RESCHEDULED', 'HELD', 'RELEASED']) {
    test(`AT-108(f,g): replay rejects a correctly signed ${kind} after ${rebind ? 'rebind' : 'recovery'} of its own storage`, async (t) => {
      const f = await createRelayFixture(t);
      const seeded = kind === 'EXPIRED' ? await f.seedOverdue(`replay-${kind}`) : await f.seedPending(`replay-${kind}`);
      if (kind === 'RELEASED') {
        const operator = await operatorFor(t, f);
        await operator.record({ intentId: seeded.intentId, kind: 'HELD', commandId: 'held-before-recovery', reason: 'test' });
      }
      if (rebind) await recover(f, { storageId: id('d'), rebind: { previousStorageId: f.storageBinding.id } });
      else await recover(f);
      const prefix = f.events(), before = bytes(f);
      const row = await f.signedCompensation({
        intentId: seeded.intentId, kind,
        reason: kind === 'EXPIRED' ? 'deadline' : kind === 'RESCHEDULED' ? 'operator' : 'test',
        ...(kind === 'EXPIRED' ? {} : { commandId: `signed-${kind}` }),
        ...(kind === 'RESCHEDULED' ? { expiresAt: f.clock.now() + 30_000 } : {}),
      });
      const rejected = replay([...prefix, row]);
      assert.equal(rejected.status, 'REJECTED', JSON.stringify(rejected));
      assert.equal(rejected.position, prefix.length);
      assert.match(rejected.reason, /^RELAY_STORAGE_RECOVERED(?::|$)/);
      assert.deepEqual(bytes(f), before, 'a replay vector never changes the live history');
    });
  }
}

test('AT-108(k): an already EXPIRED chain stays closed across recovery and replay reports RELAY_CHAIN first', async (t) => {
  const f = await createRelayFixture(t), seeded = await f.seedOverdue('expired-before-recovery');
  await seeded.shared.recording().connector.recordRelayExpired({ intentId: seeded.intentId });
  assert.equal(f.state().relays.get(seeded.intentId).status, 'EXPIRED');
  await recover(f);
  const state = f.state();
  assert.equal(state.relayOpen.has(seeded.intentId), false);
  assert.equal(state.relayRecovered.has(seeded.intentId), false);
  const row = await f.signedCompensation({ intentId: seeded.intentId, kind: 'CANCELLED', reason: 'test', commandId: 'closed-before-recovery' });
  const result = replay([...f.events(), row]);
  assert.equal(result.status, 'REJECTED');
  assert.match(result.reason, /^RELAY_CHAIN(?::|$)/);
});

for (const missing of [false, true]) {
  test(`AT-108 signed intent vector: ${missing ? 'missing' : 'unbound'} storageId cannot register a wait`, async (t) => {
    const f = await createRelayFixture(t), seeded = await f.seedPending(`invalid-storage-${missing}`);
    const original = f.rows(seeded.intentId).find(({ event }) => event.type === 'RELAY_INTENT_RECORDED');
    assert.ok(original);
    const prefix = f.events().slice(0, original.index), replayed = replay(prefix);
    assert.equal(replayed.status, 'ACCEPTED');
    const positive = replay([...prefix, original.event]);
    assert.equal(positive.status, 'ACCEPTED', 'the original real signed intent is the positive control');
    // Mutation of an actual accepted row, signed again by its admitted connector;
    // no second admission/row fixture or replay-state injection is used.
    const { relayAuthorization: _previousAuthorization, ...data } = original.event.data;
    if (missing) delete data.storageId;
    else data.storageId = id('e');
    const signed = await signedRelayRow({ type: original.event.type, data, events: prefix,
      sessionId: f.connectorSigner.session, signHash: f.connectorSigner.signHash,
      eventId: `vector:storage:${missing}`, timestamp: original.event.timestamp });
    const before = bytes(f), result = replay([...prefix, signed]);
    assert.equal(result.status, 'REJECTED', JSON.stringify(result));
    assert.equal(result.position, prefix.length);
    if (missing) assert.equal(result.code, 'EVENT_DATA_INVALID');
    else assert.match(result.reason, /^RELAY_STORAGE(?::|$)/);
    assert.deepEqual(bytes(f), before);
  });
}

for (const mutation of ['connector-epoch', 'unrelated-head']) {
  test(`direct real Core step: ${mutation} while connector SIGN is parked rejects the stale step without append`, { timeout: 15_000 }, async (t) => {
    const entered = Promise.withResolvers(), release = Promise.withResolvers();
    const f = await createRelayFixture(t, { async connectorSignHash(hash, sign) {
      entered.resolve(); await release.promise; return sign(hash);
    } });
    const operation = f.operation(`direct-sign-${mutation}`), shared = await f.openShared();
    let failure;
    const pending = shared.run(operation, f.adapter(), {
      resumeUndispatched: true, noDispatchStart: () => true,
      async beforeInvoke(_context, relay) {
        try { await relay.recordRelayIntent(f.intentInput(operation.intentId)); }
        catch (error) { failure = error; }
        return { status: 'NOT_DISPATCHED', reason: 'DIRECT_CAS_CONTROL' };
      },
    });
    try {
      await Promise.race([entered.promise, pending.then(() => assert.fail('the real connector signer was not reached'))]);
      if (mutation === 'connector-epoch') await f.owner.advanceEpoch({ agent: 'connector', from: 1, to: 2 });
      else await f.owner.createRole({ id: 'foreign-head-during-direct-sign' });
      const afterOwner = bytes(f);
      release.resolve();
      const result = await pending;
      assert.equal(result.reason, 'DIRECT_CAS_CONTROL');
      assert.equal(failure?.code, 'HISTORY_CONFLICT');
      assert.equal(f.signs(), 1);
      assert.equal(f.rows(operation.intentId).length, 0);
      assert.deepEqual(bytes(f), afterOwner);
    } finally { release.resolve(); }
  });
}

for (const kind of ['result', 'EXPIRED', 'RESCHEDULED', 'HELD', 'RELEASED']) {
  test(`AT-109(b) complete variant: wrong active binding refuses ${kind} before signing or host inspection`, async (t) => {
    const f = await createRelayFixture(t);
    const seeded = kind === 'EXPIRED' ? await f.seedOverdue(`foreign-${kind}`) : await f.seedPending(`foreign-${kind}`);
    if (kind === 'RELEASED') {
      const operator = await operatorFor(t, f);
      await operator.record({ intentId: seeded.intentId, kind: 'HELD', commandId: 'valid-release-setup', reason: 'test' });
    }
    const binding = { id: id('7'), slot: 'foreign-writer-binding' };
    await recover(f, { storageId: binding.id, slot: binding.slot });
    let signs = 0, checks = 0;
    const identity = kind === 'result' || kind === 'EXPIRED' ? f.connectorSigner : f.operatorSigner;
    const writer = writers(t, f, { identity, binding, signHash(hash) { signs++; return identity.signHash(hash); } });
    const before = bytes(f);
    const attempt = kind === 'result' ? writer.result(f.resultInput(seeded.intentId))
      : writer.compensation({ intentId: seeded.intentId, kind,
        reason: kind === 'EXPIRED' ? 'deadline' : kind === 'RESCHEDULED' ? 'operator' : 'test',
        ...(kind === 'EXPIRED' ? {} : { commandId: `foreign-${kind}` }),
        ...(kind === 'RESCHEDULED' ? { expiresAt: f.clock.now() + 30_000 } : {}) }, () => { checks++; });
    await assert.rejects(attempt, denied('RELAY_STORAGE_MISMATCH'));
    assert.equal(signs, 0); assert.equal(checks, 0); assert.deepEqual(bytes(f), before);
  });
}

test('AT-109(c) complete variant: intent takes its factory binding and rejects a caller storageId before signing', async (t) => {
  const f = await createRelayFixture(t), binding = { id: id('6'), slot: 'intent-factory-binding' };
  await recover(f, { storageId: binding.id, slot: binding.slot });
  const operation = f.operation('factory-storage-only'), shared = await f.openShared({ storageBinding: binding });
  const admitted = await shared.run(operation, f.adapter(), {
    resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { return { status: 'NOT_DISPATCHED', reason: 'FACTORY_BINDING_ADMISSION_ONLY' }; },
  });
  assert.equal(admitted.reason, 'FACTORY_BINDING_ADMISSION_ONLY');
  assert.equal(f.state().intentAdmissions.has(operation.intentId), true);
  assert.equal(f.state().relays.has(operation.intentId), false);
  let signs = 0;
  const writer = writers(t, f, { binding, signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } });
  const before = bytes(f);
  await assert.rejects(writer.intent({ ...f.intentInput(operation.intentId), storageId: f.storageBinding.id }), (error) => error?.code === 'INVALID_INPUT');
  assert.equal(signs, 0); assert.deepEqual(bytes(f), before);
  const result = await writer.intent(f.intentInput(operation.intentId));
  assert.equal(signs, 1);
  const row = f.rows(operation.intentId).find(({ event }) => event.id === result.eventId);
  assert.ok(row); assert.equal(row.event.data.storageId, binding.id);
  assert.notEqual(row.event.data.storageId, f.storageBinding.id);
});

test('AT-108(e) complete variant: predeclared operation is admitted immediately after the recovery event and registers', async (t) => {
  const f = await createRelayFixture(t), operation = f.operation('adjacent-post-recovery');
  const declaring = await f.openShared(), marker = new Error('DECLARATION_ONLY_CONTROL');
  let intercepted = false;
  setH2AwaitHook((name) => {
    if (name === 'sign-admission') { intercepted = true; throw marker; }
  });
  try {
    await assert.rejects(declaring.run(operation, f.adapter(), {
      resumeUndispatched: true, noDispatchStart: () => true,
      async beforeInvoke() { return { status: 'NOT_DISPATCHED', reason: 'DECLARATION_ONLY_CONTROL' }; },
    }), (error) => error === marker);
  } finally { setH2AwaitHook(undefined); }
  assert.equal(intercepted, true);
  assert.equal(f.state().intentDeclarations.has(operation.intentId), true, 'a real signed declaration is retained');
  assert.equal(f.state().intentAdmissions.has(operation.intentId), false);
  await declaring.close();
  await recover(f);
  const generation = f.state().storageGenerations.get(f.storageBinding.id);
  assert.equal(f.state().head.position, generation.eventPosition, 'no fixture event intervenes after recovery');
  const shared = await f.openShared();
  let completed = false, hookFailure;
  const result = await shared.run(operation, f.adapter(), {
    resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke(context, relay) {
      try {
        assert.equal(context.admissionHead.position, generation.eventPosition + 1, 'the actual admission is the immediately next event');
        await relay.recordRelayIntent(f.intentInput(operation.intentId));
        completed = true;
        return { status: 'NOT_DISPATCHED', reason: 'ADJACENT_ADMISSION_CONTROL' };
      } catch (error) { hookFailure = error; throw error; }
    },
  });
  if (hookFailure !== undefined) throw hookFailure;
  assert.equal(completed, true); assert.equal(result.reason, 'ADJACENT_ADMISSION_CONTROL');
  assert.equal(f.state().relays.get(operation.intentId).storageId, f.storageBinding.id);
  assert.equal(replay(f.events()).status, 'ACCEPTED');
});

for (const path of ['queued', 'step']) {
  for (const [subcase, scenario] of [['a', 'recovered'], ['b', 'other-binding'], ['d', 'host-throw'], ['e', 'current']]) {
    test(`AT-109(g/${subcase}): ${path} EXPIRED applies the ${scenario} storage/host rule`, async (t) => {
      const f = await createRelayFixture(t), seeded = await f.seedOverdue(`${path}-${scenario}`);
      let binding = f.storageBinding;
      if (scenario === 'recovered') await recover(f);
      if (scenario === 'other-binding') {
        binding = { id: id('9'), slot: 'alternate-expiry-storage' };
        await recover(f, { storageId: binding.id, slot: binding.slot });
      }
      const snapshot = f.state(), declaredTerms = snapshot.intentDeclarations.get(seeded.intentId).data.termsCommitment;
      let checks = 0;
      const shared = await f.openShared({ storageBinding: binding, relayDispatchNotStarted(intentId, facts) {
        checks++;
        assert.equal(intentId, seeded.intentId);
        assert.equal(Object.isFrozen(facts), true);
        assert.equal(facts.storage.record.generationId, snapshot.storageGenerations.get(binding.id).generationId);
        assert.equal(facts.termsCommitment, declaredTerms);
        if (scenario === 'host-throw') throw { secret: 'expiry-host-value', code: 'HOST_CHOSEN_CODE' };
        return true;
      } });
      const signsBefore = f.signs();
      async function check(invoke) {
        const before = bytes(f);
        if (scenario === 'current') {
          const result = await invoke();
          assert.equal(typeof result.eventId, 'string');
          assert.equal(f.state().relays.get(seeded.intentId).status, 'EXPIRED');
        } else {
          await assert.rejects(invoke(), (error) => {
            assert.equal(error.code, 'TRANSITION_REJECTED');
            assert.equal(error.detail.reason, scenario === 'recovered' ? 'RELAY_STORAGE_RECOVERED'
              : scenario === 'other-binding' ? 'RELAY_STORAGE_MISMATCH' : 'HOST_PRECONDITION_REFUSED');
            if (scenario === 'host-throw') {
              assert.equal(error.detail.hostCode, 'STORAGE_UNAVAILABLE');
              assert.equal(JSON.stringify(error).includes('expiry-host-value'), false);
              assert.equal(JSON.stringify(error).includes('HOST_CHOSEN_CODE'), false);
            }
            return true;
          });
          assert.deepEqual(bytes(f), before);
        }
      }
      if (path === 'queued') await check(() => shared.recording().connector.recordRelayExpired({ intentId: seeded.intentId }));
      else {
        let entered = false, completed = false, hookFailure;
        const result = await shared.run(f.operation(`carrier-${scenario}`), f.adapter(), {
          resumeUndispatched: true, noDispatchStart: () => true,
          async beforeInvoke(_context, relay) {
            entered = true;
            try {
              await check(() => relay.recordRelayExpired({ intentId: seeded.intentId }));
              completed = true;
              return { status: 'NOT_DISPATCHED', reason: 'EXPIRY_CARRIER_CONTROL' };
            } catch (error) { hookFailure = error; throw error; }
          },
        });
        if (hookFailure !== undefined) throw hookFailure;
        assert.equal(entered, true); assert.equal(completed, true); assert.equal(result.reason, 'EXPIRY_CARRIER_CONTROL');
      }
      const blockedBeforeSigning = scenario === 'recovered' || scenario === 'other-binding';
      assert.equal(checks, blockedBeforeSigning ? 0 : 1);
      assert.equal(f.signs() - signsBefore, blockedBeforeSigning ? 0 : 1);
    });
  }
}

test('AT-108(c,e): a real admission after rebind accepts the active storage and rejects the retired id on a signed intent', async (t) => {
  const f = await createRelayFixture(t), activeId = id('f');
  await recover(f, { storageId: activeId, rebind: { previousStorageId: f.storageBinding.id } });
  const operation = f.operation('retired-intent'), shared = await f.openShared({ storageBinding: { slot: f.storageBinding.slot, id: activeId } });
  await shared.run(operation, f.adapter(), {
    resumeUndispatched: true, noDispatchStart: () => true,
    async beforeInvoke() { return { status: 'NOT_DISPATCHED', reason: 'ADMISSION_ONLY_VECTOR_PREFIX' }; },
  });
  const state = f.state(), admission = state.intentAdmissions.get(operation.intentId);
  assert.ok(admission); assert.equal(state.relays.has(operation.intentId), false);
  const prefix = f.events(), before = bytes(f);
  for (const [storageId, expected] of [[f.storageBinding.id, 'REJECTED'], [activeId, 'ACCEPTED']]) {
    const row = await signedRelayRow({
      type: 'RELAY_INTENT_RECORDED', events: prefix, sessionId: f.connectorSigner.session,
      signHash: f.connectorSigner.signHash, eventId: `vector:retired:${expected}`, timestamp: f.clock.now(),
      data: { ...f.intentInput(operation.intentId), admissionEventId: admission.admissionEventId,
        durableAdmissionHead: { hash: admission.admissionHead.hash, position: admission.admissionHead.position }, storageId },
    });
    const result = replay([...prefix, row]);
    assert.equal(result.status, expected, JSON.stringify(result));
    if (expected === 'REJECTED') assert.match(result.reason, /^RELAY_STORAGE(?::|$)/);
  }
  assert.deepEqual(bytes(f), before);
});

for (const rebind of [false, true]) {
  test(`AT-108(f,g): an actual signed ANCHORED row cannot follow ${rebind ? 'rebind' : 'recovery'}`, async (t) => {
    const f = await createRelayFixture(t), seeded = await f.seedPending('signed-recovered-result');
    const validPrefix = f.events(), validChain = f.state().relays.get(seeded.intentId);
    const positive = await signedRelayRow({ type: 'RELAY_RESULT_RECORDED', events: validPrefix,
      sessionId: f.connectorSigner.session, signHash: f.connectorSigner.signHash,
      data: { ...f.resultInput(seeded.intentId), kind: 'ANCHORED', seq: validChain.seq + 1 }, eventId: 'vector:valid:anchored' });
    assert.equal(replay([...validPrefix, positive]).status, 'ACCEPTED', 'the same correctly shaped signed result is accepted before recovery');
    if (rebind) await recover(f, { storageId: id('8'), rebind: { previousStorageId: f.storageBinding.id } });
    else await recover(f);
    const prefix = f.events(), before = bytes(f), chain = f.state().relays.get(seeded.intentId);
    const row = await signedRelayRow({ type: 'RELAY_RESULT_RECORDED', events: prefix,
      sessionId: f.connectorSigner.session, signHash: f.connectorSigner.signHash,
      data: { ...f.resultInput(seeded.intentId), kind: 'ANCHORED', seq: chain.seq + 1 }, eventId: 'vector:recovered:anchored' });
    const result = replay([...prefix, row]);
    assert.equal(result.status, 'REJECTED', JSON.stringify(result));
    assert.match(result.reason, /^RELAY_STORAGE_RECOVERED(?::|$)/);
    assert.deepEqual(bytes(f), before);
  });
}
