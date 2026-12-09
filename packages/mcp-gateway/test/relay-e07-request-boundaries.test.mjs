// RCR-GW-01: real admitted exactly-once PENDING reruns keep missing-request
// dispatch uncertainty. Existing AT110(l)/(n) remain unchanged controls.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { checkStorageGeneration } from '../dist/storage-generation.js';
import { h2Trace, STORE_CUT, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
for (const overdue of [false, true]) {
  test(`RCR-GW-01: actual ${overdue ? 'overdue' : 'in-time'} PENDING rerun with request gone is unknown; valid-request input mismatch stays Base refusal`, { timeout: 20_000 }, async t => {
    const f = await relayStorageFixture(t, { label: `e07-request-${overdue}` });
    const out = process.env.E07_REGRESS_EVIDENCE === undefined ? join(f.directory, 'e07-evidence')
      : join(process.env.E07_REGRESS_EVIDENCE, overdue ? 'overdue' : 'in-time');
    mkdirSync(out, { recursive: true });
    const observation = { scope: 'Native RCR-GW-01 exact-once PENDING retained-request boundary only; no VM/wholeAT claim.', overdue, snapshots: [] };
    let gateway, request, held, signs = 0;
    const snapshot = label => {
      const state = f.state(), H = f.historyBytes(), providerPath = join(f.directory, 'case', 'tickets.calls.jsonl');
      writeFileSync(join(out, `${label}.history.jsonl`), H);
      writeFileSync(join(out, `${label}.provider.jsonl`), existsSync(providerPath) ? readFileSync(providerPath) : Buffer.alloc(0));
      const row = { label, signs, historyBytes: H.length, historySHA256: sha(H), head: state.head,
        requestPresent: existsSync(f.requestPath()), attemptPresent: existsSync(f.paths().attempt), providerCalls: f.countCalls(),
        consumptionPresent: state.intentConsumptions.has(f.operationId), relay: state.relays.get(f.operationId),
        relayEvents: state.events.filter(e => e.type.startsWith('RELAY_') && e.data.intentId === f.operationId) };
      observation.snapshots.push(row); return row;
    };
    try {
      await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'e07-request-boundary' });
      let clock = Math.max(Date.now(), f.state().head.canonicalTime) + 1;
      gateway = await f.open({ local: { ...f.local, now: () => clock }, relay: { expiresAfterMs: overdue ? 1000 : 60_000 },
        connectorSigner: { session: f.connectorSigner.session, signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } } });
      const registered = await gateway.run('create_incident_ticket', relayTitle); observation.registration = registered;
      assert.equal(registered.reason, 'DELAYED'); assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
      const before = snapshot('registered');
      const inputMismatch = await gateway.run('create_incident_ticket', { title: 'Different arguments for the already-admitted fixed job' });
      observation.validRetainedInputMismatch = inputMismatch;
      const mismatch = snapshot('after-input-mismatch');
      assert.equal(inputMismatch.status, 'NOT_DISPATCHED'); assert.equal(inputMismatch.reason, 'ADMISSION_MISMATCH');
      assert.equal(mismatch.historySHA256, before.historySHA256); assert.equal(mismatch.signs, before.signs);
      request = f.requestPath(); held = request + '.held-by-test';
      writeFileSync(join(out, 'retained-request.json'), readFileSync(request));
      observation.generationBefore = checkStorageGeneration(f.local.historyFile, f.config.storage, f.binding(), f.storageView());
      renameSync(request, held);
      if (overdue) clock = f.state().relays.get(f.operationId).expiresAt + 1;
      observation.nowAtRerun = clock;
      const lost = snapshot('request-gone-before-rerun'), start = h2Trace.length;
      const actual = await gateway.run('create_incident_ticket', relayTitle);
      observation.actual = actual; observation.actualTrace = h2Trace.slice(start);
      const after = snapshot('after-missing-request-rerun');
      observation.generationAfter = checkStorageGeneration(f.local.historyFile, f.config.storage, f.binding(), f.storageView());
      assert.deepEqual(observation.generationAfter, observation.generationBefore);
      assert.equal(after.historySHA256, lost.historySHA256); assert.equal(after.signs, lost.signs);
      assert.equal(after.providerCalls, 0); assert.equal(after.attemptPresent, false); assert.equal(after.consumptionPresent, false);
      assert.equal(after.relay.status, 'PENDING'); assert.deepEqual(after.relayEvents.map(e => e.data.kind ?? e.type), ['RELAY_INTENT_RECORDED']);
      assert.equal(observation.actualTrace.some(e => e.kind === 'DISPATCH_START'), false);
      assert.equal(observation.actualTrace.some(e => e.kind === 'VALIDATE' && e.name === 'V1'), false);
      renameSync(held, request); held = undefined;
      if (!overdue) f.persist();
      const healthy = await gateway.run('create_incident_ticket', relayTitle); observation.restoredRequestControl = healthy;
      const restored = snapshot('after-request-restored');
      if (overdue) {
        assert.equal(healthy.status, 'NOT_DISPATCHED'); assert.equal(healthy.reason, 'ANCHOR_EXPIRED');
        assert.equal(restored.providerCalls, 0); assert.equal(restored.attemptPresent, false); assert.equal(restored.relay.status, 'EXPIRED');
        assert.deepEqual(restored.relayEvents.map(e => e.data.kind ?? e.type), ['RELAY_INTENT_RECORDED', 'EXPIRED']);
      } else {
        assert.equal(healthy.status, 'RESPONSE_RETAINED'); assert.equal(healthy.dispatchPerformed, true);
        assert.equal(restored.providerCalls, 1); assert.equal(restored.attemptPresent, true); assert.equal(restored.relay.status, 'ANCHORED');
      }
      // Last: retain actual failure/healthy raw history before the unchanged
      // old-source false no-dispatch answer triggers the strict E07 oracle.
      assert.equal(actual.status, 'OUTCOME_UNKNOWN', 'RCR-GW-01: a PENDING missing-request rerun cannot establish dispatch absence');
      assert.equal(actual.reason, 'RELAY_STORAGE_MISMATCH'); assert.equal(actual.externalOutcome, 'NOT_PROVEN');
      assert.equal(Object.hasOwn(actual, 'dispatchPerformed'), false); assert.equal(Object.hasOwn(actual, 'message'), false);
      assert.equal(Object.hasOwn(actual, 'nextStep'), false);
    } finally {
      if (held !== undefined && existsSync(held)) renameSync(held, request);
      writeFileSync(join(out, 'OBSERVATION-01.json'), JSON.stringify(observation, null, 2) + '\n');
      await gateway?.close();
    }
  });
}

test('RCR-GW-02: later unavailable generation preserves actual relay-write uncertainty and candidate identity', { timeout: 20_000 }, async t => {
  const f = await relayStorageFixture(t, { label: 'e07-late-generation' });
  const out = process.env.E07_REGRESS_EVIDENCE === undefined ? join(f.directory, 'e07-evidence') : join(process.env.E07_REGRESS_EVIDENCE, 'late-generation');
  mkdirSync(out, { recursive: true });
  const observation = { scope: 'Native RCR-GW-02 supported STORE_CUT fault; Core private result is source-correlated, not intercepted.', snapshots: [] };
  let gateway, clock, signs = 0, armed = false, fired = false;
  const marker = join(f.config.storage, 'irontrellis-storage-generation.json'), held = marker + '.held-by-test';
  const snapshot = label => {
    const state = f.state(), H = f.historyBytes(), provider = join(f.directory, 'case', 'tickets.calls.jsonl');
    writeFileSync(join(out, `${label}.history.jsonl`), H);
    writeFileSync(join(out, `${label}.provider.jsonl`), existsSync(provider) ? readFileSync(provider) : Buffer.alloc(0));
    const s = { label, signs, historySHA256: sha(H), historyBytes: H.length, head: state.head, markerPresent: existsSync(marker),
      attemptPresent: existsSync(f.paths().attempt), providerCalls: f.countCalls(), consumptionPresent: state.intentConsumptions.has(f.operationId),
      relay: state.relays.get(f.operationId), relayEvents: state.events.filter(e => e.type.startsWith('RELAY_') && e.data.intentId === f.operationId) };
    observation.snapshots.push(s); return s;
  };
  try {
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'e07-late-generation' });
    clock = Math.max(Date.now(), f.state().head.canonicalTime) + 1;
    gateway = await f.open({ local: { ...f.local, now: () => clock }, relay: { expiresAfterMs: 1000 },
      connectorSigner: { session: f.connectorSigner.session, signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } } });
    assert.equal((await gateway.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
    clock = f.state().relays.get(f.operationId).expiresAt + 1;
    writeFileSync(join(out, 'marker-before.json'), readFileSync(marker));
    const before = snapshot('before-generation-loss'), start = h2Trace.length;
    setH2AwaitHook(name => { if (name === 'gateway/relay-await-002') armed = true; });
    STORE_CUT.hook = name => {
      if (!armed || name !== 'before-append') return;
      armed = false; fired = true; delete STORE_CUT.hook;
      observation.cut = { name, signs, markerPresentBefore: existsSync(marker) };
      renameSync(marker, held);
      throw Object.assign(new Error('synthetic actual EXPIRED pre-append fault with generation subsequently unavailable'), { code: 'EIO' });
    };
    const actual = await gateway.run('create_incident_ticket', relayTitle);
    setH2AwaitHook(undefined); delete STORE_CUT.hook;
    observation.actual = actual; observation.actualTrace = h2Trace.slice(start);
    const after = snapshot('after-late-generation-failure');
    assert.equal(fired, true); assert.equal(after.markerPresent, false); assert.equal(after.historySHA256, before.historySHA256);
    assert.equal(after.signs - before.signs, 1); assert.equal(after.providerCalls, 0); assert.equal(after.attemptPresent, false); assert.equal(after.consumptionPresent, false);
    assert.equal(after.relay.status, 'PENDING'); assert.deepEqual(after.relayEvents.map(e => e.data.kind ?? e.type), ['RELAY_INTENT_RECORDED']);
    assert.equal(actual.reason, 'WRITE_UNCONFIRMED'); assert.equal(actual.relayWrite.kind, 'EXPIRED'); assert.equal(actual.relayWrite.written, 'UNKNOWN');
    assert.equal(typeof actual.relayWrite.eventId, 'string');
    assert.equal(f.state().events.some(e => e.id === actual.relayWrite.eventId), false, 'the caller retains this write candidate, not another row');
    renameSync(held, marker);
    writeFileSync(join(out, 'marker-restored.json'), readFileSync(marker));
    const healthy = await gateway.run('create_incident_ticket', relayTitle); observation.restoredGenerationControl = healthy;
    const restored = snapshot('after-generation-restored');
    assert.equal(healthy.status, 'NOT_DISPATCHED'); assert.equal(healthy.reason, 'ANCHOR_EXPIRED');
    assert.equal(restored.relay.status, 'EXPIRED'); assert.equal(restored.providerCalls, 0); assert.equal(restored.attemptPresent, false);
    // This intentionally tests the public uncertainty channel, without claiming
    // the pre-append injection establishes any historical external safety fact.
    assert.equal(actual.status, 'OUTCOME_UNKNOWN', 'Core no-start uncertainty survives the later generation-read failure');
    assert.equal(actual.externalOutcome, 'NOT_PROVEN'); assert.equal(Object.hasOwn(actual, 'dispatchPerformed'), false);
    assert.equal(Object.hasOwn(actual, 'message'), false);
  } finally {
    setH2AwaitHook(undefined); delete STORE_CUT.hook;
    if (existsSync(held) && !existsSync(marker)) renameSync(held, marker);
    writeFileSync(join(out, 'OBSERVATION-01.json'), JSON.stringify(observation, null, 2) + '\n');
    await gateway?.close();
  }
});
