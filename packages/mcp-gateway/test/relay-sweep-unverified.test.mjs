// Defensive retained-request refusal control: no production seams or state injection.
import test from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync, lstatSync } from 'node:fs';
import { join } from 'node:path';
import { createGateway } from '../dist/gateway.js';
import { retainedRelayRequest } from '../dist/outbox-relay.js';
import { openRetainedRequestReader, beginRecordReadOperation } from '../dist/retained-request.js';
import { algorithmFor } from '../dist/data.js';
import { dispatchPaths } from '../dist/dispatch-files.js';
import { openRelayProducer } from '../../core/test/support/relay-fixture.mjs';
import { relayStorageFixture, retainRelayOperation } from './support/relay-storage-fixture.mjs';

async function control(t, label) {
  const handles = [], ledger = { label, phases: [] };
  let f, producer, now, signs = 0;
  t.after(async () => {
    for (const handle of handles) await handle.close();
    await producer?.close();
    if (f && process.env.RELAY_SWEEP_REFUSAL_EVIDENCE) {
      const root = process.env.RELAY_SWEEP_REFUSAL_EVIDENCE; mkdirSync(root, { recursive: true });
      writeFileSync(join(root, `${label}.json`), JSON.stringify(ledger, null, 2) + '\n');
      copyFileSync(f.local.historyFile, join(root, `${label}.history.original.jsonl`));
    }
  }); // Before shared fixture cleanup, including a strict baseline failure.
  f = await relayStorageFixture(t, { label });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'sweep-refusal-control' });
  now = Math.max(Date.now(), f.state().head.canonicalTime); f.local.now = () => now;
  producer = await openRelayProducer({ ...f, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  const first = retainRelayOperation(f, `${label}:first`), second = retainRelayOperation(f, `${label}:second`);
  await producer.seedPending(first, { expiresAt: now + 1000 });
  await producer.seedPending(second, { expiresAt: now + 2000 });
  now += 3000;
  const firstPath = f.requestPath(first.intentId, first.termsCommitment), saved = join(f.directory, 'first-request.saved.json');
  const original = readFileSync(firstPath);
  renameSync(firstPath, saved);
  const options = { historyFile: f.local.historyFile, historyId: f.state().eventHistoryHashes[0],
    storage: f.config.storage, binding: f.binding(), algorithm: algorithmFor(f.local.domain) };
  const records = openRetainedRequestReader(options); handles.push(records);
  const host = { ...options, records, readRecord: operationId => beginRecordReadOperation(records, operationId,
    selector => producer.shared.operationFacts(operationId, [], selector.packedItem ?? undefined)) };
  const states = () => [first, second].map(operation => f.state().relays.get(operation.intentId).status);
  const expiryRows = () => f.state().events.filter(event => event.type === 'RELAY_COMPENSATION_RECORDED' && event.data.kind === 'EXPIRED');
  const snapshot = phase => {
    const value = { phase, connectorSigns: signs, states: states(), expiryRows: expiryRows(),
      providerCalls: f.countCalls(), attempts: [first, second].map(operation => existsSync(dispatchPaths(f.config.storage, operation.intentId).attempt)) };
    ledger.phases.push(value); return value;
  };
  const open = async () => {
    const gateway = await createGateway({ ...f.config, local: f.local, anchoring: f.anchoring, relay: { expiresAfterMs: 60_000 },
      connectorSigner: { session: f.connectorSigner.session, async signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } } });
    handles.push(gateway); return gateway;
  };
  ledger.intents = [first.intentId, second.intentId]; ledger.deadlineOrder = [now - 2000, now - 1000];
  if (process.env.RELAY_SWEEP_REFUSAL_EVIDENCE) {
    mkdirSync(process.env.RELAY_SWEEP_REFUSAL_EVIDENCE, { recursive: true });
    writeFileSync(join(process.env.RELAY_SWEEP_REFUSAL_EVIDENCE, `${label}.first-request.original.json`), original);
  }
  return { f, first, second, firstPath, saved, host, open, snapshot, states, expiryRows,
    classify: () => retainedRelayRequest(host, first.intentId, first.termsCommitment), signs: () => signs };
}

test('sweep UNVERIFIED EISDIR request stops the opening pass; restoration permits a later pass', async t => {
  const c = await control(t, 'unverified-eisdir');
  mkdirSync(c.firstPath, { mode: 0o700 }); assert.equal(lstatSync(c.firstPath).isDirectory(), true);
  assert.equal(c.classify(), 'UNVERIFIED');
  const before = c.f.historyBytes(), firstGateway = await c.open(), blocked = c.snapshot('UNVERIFIED-opening');
  assert.deepEqual(blocked.states, ['PENDING', 'PENDING']);
  assert.equal(blocked.expiryRows.length, 0); assert.equal(blocked.connectorSigns, 0);
  assert.equal(blocked.providerCalls, 0); assert.deepEqual(blocked.attempts, [false, false]);
  assert.deepEqual(c.f.historyBytes(), before, 'uncertain first request permits no sweep write');
  await firstGateway.close();
  rmSync(c.firstPath, { recursive: true }); renameSync(c.saved, c.firstPath);
  assert.equal(c.classify(), 'CURRENT');
  // A fresh constructor is a later bounded opening pass; no cursor/seam repair.
  await c.open(); const restored = c.snapshot('CURRENT-later-opening');
  assert.deepEqual(restored.states, ['EXPIRED', 'EXPIRED']);
  assert.deepEqual(restored.expiryRows.map(event => event.data.intentId), [c.first.intentId, c.second.intentId]);
  assert.equal(restored.connectorSigns, 2); assert.equal(restored.providerCalls, 0); assert.deepEqual(restored.attempts, [false, false]);
});

test('sweep OTHER absent request skips the first chain and expires the later eligible chain', async t => {
  const c = await control(t, 'other-absent');
  assert.equal(existsSync(c.firstPath), false); assert.equal(c.classify(), 'OTHER');
  await c.open(); const observed = c.snapshot('OTHER-opening');
  assert.deepEqual(observed.states, ['PENDING', 'EXPIRED']);
  assert.deepEqual(observed.expiryRows.map(event => event.data.intentId), [c.second.intentId]);
  assert.equal(observed.connectorSigns, 1); assert.equal(observed.providerCalls, 0); assert.deepEqual(observed.attempts, [false, false]);
});
