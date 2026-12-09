// Adds only the three missing AT098(d,g) observations. It does not rerun the
// existing host inventory/matrix, lifetime, writer-step or CLI suites.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { createRelayFixture, deferred, turn } from './support/relay-fixture.mjs';
import { storageGenerationView, relayCommandRowId } from '../src/index.ts';
import { openRelayOperator, openHistoryStore } from '../src/store.ts';

const digest = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const bytes = f => readFileSync(f.local.historyFile);
const input = (intentId, commandId) => ({ intentId, kind: 'HELD', commandId, reason: 'host-boundary' });
const compactError = error => ({ name: error.name, message: error.message,
  ...(typeof error.code === 'string' ? { code: error.code } : {}),
  ...(typeof error.mayHaveCommitted === 'boolean' ? { mayHaveCommitted: error.mayHaveCommitted } : {}),
  detailPresent: Object.hasOwn(error, 'detail'),
  ...(error.detail === undefined ? { detailType: 'undefined' } : { detail: error.detail }) });
const mark = (trace, event, data = {}) => trace.push({ index: trace.length, event, ...data });
function evidence(t, label, f, before, data) {
  const after = bytes(f);
  t.diagnostic('AT098_HOST_JSON_BASE64 ' + Buffer.from(JSON.stringify({ label,
    historyBeforeBase64: before.toString('base64'), historyAfterBase64: after.toString('base64'),
    historyBeforeSha256: digest(before), historyAfterSha256: digest(after), historyBytesUnchanged: before.equals(after),
    ...data })).toString('base64'));
}

// Count the actual node:crypto call only while this fixture's real operator
// signer is executing. Other background signers cannot inflate these counts.
function nativeSigner(f, traceOf) {
  const original = crypto.sign;
  let signing = false;
  const counts = { signerCalls: 0, signerReturns: 0, nativeCalls: 0, nativeReturns: 0 };
  crypto.sign = (...args) => {
    if (!signing) return original(...args);
    counts.nativeCalls++; mark(traceOf(), 'native-sign-enter');
    const result = original(...args);
    counts.nativeReturns++; mark(traceOf(), 'native-sign-return', { bytes: result.length });
    return result;
  };
  syncBuiltinESMExports();
  return { counts, async signHash(hash) {
    counts.signerCalls++; mark(traceOf(), 'signer-enter');
    let pending;
    signing = true;
    try { pending = f.operatorSigner.signHash(hash); } finally { signing = false; }
    const signature = await pending;
    counts.signerReturns++; mark(traceOf(), 'signer-return');
    return signature;
  }, restore() { crypto.sign = original; syncBuiltinESMExports(); } };
}
const open = (f, signer, host) => openRelayOperator({ historyFile: f.local.historyFile, domain: f.local.domain,
  owner: f.local.owner, controller: f.local.controller, session: f.operatorSigner.session,
  now: f.clock.now, signHash: signer.signHash, storageBinding: f.storageBinding }, { dispatchNotStarted: host });

// The wrapper observes the SAME Core FileHistoryStore class as the real handle.
// It invokes the original once. Its callback records only an actual synchronous
// exception and rethrows that exact object while the writer lock is still held.
function observeLockedGuard(f, activeOf) {
  const reader = openHistoryStore(f.local.historyFile, { inspect: true, witness: false });
  const prototype = Object.getPrototypeOf(reader), original = prototype.withExclusiveWriter;
  const counts = { configuredPath: f.local.historyFile, canonicalPath: reader.path,
    observedPaths: [], entries: 0, targetEntries: 0, callbackEntries: 0, guardThrows: 0 };
  reader.close();
  prototype.withExclusiveWriter = function (callback) {
    counts.entries++;
    const actualPath = this.path;
    if (!counts.observedPaths.includes(actualPath)) counts.observedPaths.push(actualPath);
    if (actualPath !== counts.canonicalPath) return original.call(this, callback);
    counts.targetEntries++;
    return original.call(this, (...args) => {
      counts.callbackEntries++;
      try { return callback(...args); }
      catch (error) {
        const active = activeOf();
        if (active?.hostReturned && active.guardError === undefined) {
          active.guardError = error;
          counts.guardThrows++;
          mark(active.trace, 'locked-guard-throw', { error: compactError(error),
            storePath: actualPath, writerLockPresent: existsSync(actualPath + '.writer-lock') });
        }
        throw error;
      }
    });
  };
  return { snapshot: () => ({ ...counts, observedPaths: [...counts.observedPaths] }),
    restore() { prototype.withExclusiveWriter = original; } };
}
function frozenData(value) {
  assert.notEqual(typeof value, 'function');
  if (value === null || typeof value !== 'object') return;
  assert.equal(Object.isFrozen(value), true);
  const prototype = Object.getPrototypeOf(value);
  assert.equal(Array.isArray(value) ? prototype === Array.prototype : prototype === Object.prototype || prototype === null, true);
  for (const key of Reflect.ownKeys(value)) {
    assert.equal(typeof key, 'string');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    assert.equal(Object.hasOwn(descriptor, 'value'), true, 'facts contain only data properties');
    frozenData(descriptor.value);
  }
}

test('AT-098(d): invalid operator host returns refuse in the locked call stack before a host-queued microtask', { timeout: 15_000 }, async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending('host-same-turn');
  let active, thenCalls = 0;
  const signer = nativeSigner(f, () => active.trace), observer = observeLockedGuard(f, () => active);
  const unhandled = [], listener = reason => unhandled.push(compactError(reason));
  process.on('unhandledRejection', listener);
  const vectors = [
    ['resolved true Promise', 'native Promise', () => Promise.resolve(true)],
    ['resolved false Promise', 'native Promise', () => Promise.resolve(false)],
    ['rejected Promise', 'native Promise', () => Promise.reject(Error('test host rejection'))],
    ['thenable', 'thenable object', () => ({ then(resolve) { thenCalls++; resolve(true); } })],
    ['never-settling Promise', 'native Promise', () => new Promise(() => {})],
    ['number1', 'number', () => 1], ['string true', 'string', () => 'true'],
    ['null', 'null', () => null], ['undefined', 'undefined', () => undefined],
  ];
  try {
    for (const [label, returnType, makeReturn] of vectors) {
      active = { trace: [], hostReturned: false, hostCalls: 0 };
      const current = active, microtask = deferred(), before = bytes(f), countsBefore = { ...signer.counts };
      const operator = await open(f, signer, (...args) => {
        current.hostCalls++;
        mark(current.trace, 'host-enter', { argumentsLength: args.length, intentId: args[0],
          writerLockPresent: existsSync(f.local.historyFile + '.writer-lock') });
        queueMicrotask(() => { mark(current.trace, 'host-microtask'); microtask.resolve(); });
        const value = makeReturn();
        current.hostReturned = true; mark(current.trace, 'host-return', { returnType });
        return value;
      });
      try {
        const observerBefore = observer.snapshot();
        const running = operator.record(input(seeded.intentId, `same-turn:${label.replaceAll(' ', '-')}`))
          .then(value => ({ value }), error => ({ error }));
        await microtask.promise;
        evidence(t, `same-turn:${label}:boundary`, f, before, { returnType, trace: current.trace,
          nativeCountsBefore: countsBefore, nativeCountsAtMicrotask: { ...signer.counts },
          hostCalls: current.hostCalls, thenCalls, observerBefore, observerAtMicrotask: observer.snapshot(),
          ...(current.guardError === undefined ? { guardObserved: false } : { guardObserved: true, guardError: compactError(current.guardError) }) });
        // Preserve the real final refusal even if an observation failed. The
        // public promise's scheduling is still not the same-turn oracle.
        const result = await running, observerAfter = observer.snapshot();
        evidence(t, `same-turn:${label}:settled`, f, before, { returnType, trace: current.trace,
          hostCalls: current.hostCalls, thenCalls, nativeCountsBefore: countsBefore, nativeCountsAfter: { ...signer.counts },
          observerBefore, observerAfter,
          ...(result.error === undefined ? { value: result.value } : { error: compactError(result.error), sameErrorObjectAsLockedGuard: result.error === current.guardError }) });
        assert.ok(observerAfter.targetEntries > observerBefore.targetEntries, 'actual canonical operator store entered the observer');
        assert.ok(observerAfter.callbackEntries > observerBefore.callbackEntries, 'actual writer callback entered the observer');
        assert.equal(observerAfter.guardThrows - observerBefore.guardThrows, 1);
        const returned = current.trace.find(event => event.event === 'host-return');
        const caught = current.trace.find(event => event.event === 'locked-guard-throw');
        const checkpoint = current.trace.find(event => event.event === 'host-microtask');
        assert.ok(caught, 'actual synchronous guard refuses before the queued microtask');
        assert.equal(caught.writerLockPresent, true); assert.equal(caught.error.code, 'INVALID_INPUT');
        assert.equal(caught.error.mayHaveCommitted, false);
        assert.ok(returned.index < caught.index && caught.index < checkpoint.index);
        assert.equal(current.trace.find(event => event.event === 'host-enter').writerLockPresent, true);
        assert.ok(current.trace.find(event => event.event === 'native-sign-return').index < returned.index);
        assert.equal(result.error, current.guardError, 'observer rethrows the authentic guard object unchanged');
        assert.equal(result.error.code, 'INVALID_INPUT'); assert.equal(result.error.mayHaveCommitted, false);
        assert.equal(current.hostCalls, 1); assert.equal(thenCalls, 0);
        for (const key of Object.keys(countsBefore)) assert.equal(signer.counts[key] - countsBefore[key], 1, key);
        assert.deepEqual(bytes(f), before); assert.equal(f.rows(seeded.intentId).length, 1);
      } finally { await operator.close(); }
    }
    await turn(); await turn(); assert.deepEqual(unhandled, []);
  } finally { observer.restore(); signer.restore(); process.off('unhandledRejection', listener); }
});

test('AT-098(d): the successful true host sees complete frozen locked facts while reentry refuses synchronously', { timeout: 15_000 }, async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending('host-true-reentry'), state = f.state();
  const expectedStorage = storageGenerationView(state, f.storageBinding);
  const expectedCommitment = state.intentDeclarations.get(seeded.intentId).data.termsCommitment;
  const admission = state.intentAdmissions.get(seeded.intentId);
  const expectedFacts = { storage: expectedStorage, termsCommitment: expectedCommitment,
    recordRead: { scope: 'LOCKED_RELAY_CURRENT', selector: { operationId: seeded.intentId, packedItem: null },
      operation: { intentId: seeded.intentId, historyId: state.eventHistoryHashes[0], head: state.head,
        admission: { admissionEventId: admission.admissionEventId, admissionEventPosition: admission.admissionEventPosition,
          admissionHead: admission.admissionHead, adapterIdentity: { idempotencyKey: admission.adapterIdentity.idempotencyKey,
            submissionFingerprint: admission.adapterIdentity.submissionFingerprint } },
        declaration: { data: { termsCommitment: expectedCommitment } },
        storageGeneration: expectedStorage, storageAdmissions: state.intentAdmissions.size } } };
  const trace = [], signer = nativeSigner(f, () => trace), before = bytes(f);
  let operator, hostCalls = 0, argumentsSnapshot, originalFacts;
  try {
    operator = await open(f, signer, (...args) => {
      hostCalls++; originalFacts = args[1];
      argumentsSnapshot = { count: args.length, intentId: args[0], facts: structuredClone(args[1]),
        topLevelFrozen: Object.isFrozen(args[1]), writerLockPresent: existsSync(f.local.historyFile + '.writer-lock') };
      mark(trace, 'host-enter', argumentsSnapshot);
      assert.equal(args.length, 2); assert.equal(typeof args[0], 'string'); assert.equal(args[0], seeded.intentId);
      assert.equal(Object.getPrototypeOf(args[1]), Object.prototype);
      assert.deepEqual(Object.keys(args[1]).sort(), ['recordRead', 'storage', 'termsCommitment']); frozenData(args[1]);
      assert.deepEqual(args[1], expectedFacts);
      assert.deepEqual(args[1].storage, expectedStorage); assert.equal(args[1].termsCommitment, expectedCommitment);
      assert.equal(argumentsSnapshot.writerLockPresent, true);
      const copy = structuredClone(args[1]); copy.storage.record.retired = true;
      assert.equal(args[1].storage.record.retired, false);
      for (const [name, call] of [
        ['view', () => operator.view({ now: f.clock.now(), intents: [seeded.intentId] })],
        ['recordReadFacts', () => operator.recordReadFacts({ operationId: seeded.intentId, packedItem: null })],
        ['record', () => operator.record(input(seeded.intentId, 'inner:record'))],
        ['close', () => operator.close()],
      ]) {
        let caught;
        try { call(); } catch (error) { caught = error; }
        mark(trace, 'reentry-return', { name, ...(caught === undefined ? { caught: false } : { caught: true, error: compactError(caught) }) });
        assert.ok(caught, `${name} refuses synchronously`); assert.equal(caught.code, 'READ_UNAVAILABLE');
      }
      mark(trace, 'host-return', { value: true }); return true;
    });
    const recorded = await operator.record(input(seeded.intentId, 'true:reentry'));
    evidence(t, 'true-reentry:recorded', f, before, { argumentsSnapshot, expectedStorage, expectedCommitment,
      hostCalls, nativeCounts: signer.counts, trace, recorded });
    assert.equal(recorded.eventId, relayCommandRowId(seeded.intentId, 'true:reentry'));
    assert.equal(recorded.alreadyRecorded, false); assert.equal(recorded.receipt.seq, 1);
    assert.equal(hostCalls, 1); for (const count of Object.values(signer.counts)) assert.equal(count, 1);
    assert.equal(trace.filter(event => event.event === 'reentry-return' && event.caught === true).length, 4);
    assert.deepEqual(originalFacts, expectedFacts); frozenData(originalFacts);
    assert.equal(f.state().storageGenerations.get(f.storageBinding.id).retired, false);
    const rows = f.rows(seeded.intentId); assert.equal(rows.length, 2); assert.equal(rows[1].event.data.kind, 'HELD');
    assert.equal(rows[1].event.id, recorded.eventId); assert.equal(rows[1].index, recorded.receipt.position);
  } finally { if (operator !== undefined) await operator.close(); signer.restore(); }
});

test('AT-098(g): a reopened identical repeat preserves host count and the original position and seq receipt', { timeout: 15_000 }, async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending('host-reopened-repeat');
  const trace = [], signer = nativeSigner(f, () => trace), command = input(seeded.intentId, 'repeat:after-reopen');
  let firstHandle, secondHandle, firstHostCalls = 0, secondHostCalls = 0;
  try {
    firstHandle = await open(f, signer, () => { firstHostCalls++; return true; });
    const first = await firstHandle.record(command);
    await firstHandle.close(); firstHandle = undefined;
    const state = f.state(), row = state.events.find(event => event.id === relayCommandRowId(seeded.intentId, command.commandId));
    assert.ok(row); assert.equal(row.data.seq, 1); assert.equal(firstHostCalls, 1);
    for (const count of Object.values(signer.counts)) assert.equal(count, 1);
    const position = state.events.findIndex(event => event.id === row.id), before = bytes(f), countsBefore = { ...signer.counts };
    secondHandle = await open(f, signer, () => { secondHostCalls++; return true; });
    const repeated = await secondHandle.record(command);
    evidence(t, 'reopened-repeat:recorded', f, before, { first, repeated,
      independentOriginal: { id: row.id, position, seq: row.data.seq, timestamp: row.timestamp },
      firstHostCalls, secondHostCalls, countsBefore, countsAfter: { ...signer.counts }, trace });
    assert.equal(repeated.alreadyRecorded, true); assert.equal(repeated.eventId, row.id);
    assert.equal(repeated.position, position); assert.equal(repeated.position, first.receipt.position);
    assert.equal(repeated.seq, 1); assert.equal(repeated.seq, row.data.seq); assert.equal(repeated.seq, first.receipt.seq);
    assert.deepEqual(repeated.receipt, first.receipt, 'unchanged accepted head preserves the entire original typed receipt');
    assert.equal(firstHostCalls, 1); assert.equal(secondHostCalls, 0);
    assert.deepEqual(signer.counts, countsBefore); assert.deepEqual(bytes(f), before);
    assert.deepEqual(f.state().head, state.head); assert.deepEqual(f.state().relays.get(seeded.intentId), state.relays.get(seeded.intentId));
    assert.equal(f.state().events.filter(event => event.id === row.id).length, 1); assert.equal(f.rows(seeded.intentId).length, 2);
  } finally {
    if (firstHandle !== undefined) await firstHandle.close(); if (secondHandle !== undefined) await secondHandle.close();
    signer.restore();
  }
});
