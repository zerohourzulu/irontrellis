import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openGatewaySharedCore, openRelayOperator } from '@ramex-labs/irontrellis/adapter';
import { loadOwnerKeyFile, openHistoryStore, ownerKeyPathFor } from '@ramex-labs/irontrellis';
import { operationIdentity } from '../dist/gateway.js';
import { dispatchPaths } from '../dist/dispatch-files.js';
import { reconcileFencedAdmission, relayQueue } from '../dist/operations.js';
import { createAmbiguousStop } from '../dist/stopping-files.js';
import { readGatewayConfig, storageBindingOf } from '../dist/config.js';
import { openRecordLookup } from '../dist/record-lookup.js';
import { dispatchNotStartedFor, relayStorageFixture, relayTitle, retainRelayOperation } from './support/relay-storage-fixture.mjs';
import { openRelayProducer } from '../../core/test/support/relay-fixture.mjs';
import { setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { recordStorageRecovery } from './support/storage.mjs';
// f21 round 3: Windows has no signals; a process killed there ends with no signal and a non-zero status.
const killedBySignal = (result, message) => process.platform === "win32" ? assert.ok(result.signal === "SIGKILL" || (result.signal === null && result.status !== 0), message ?? "killed") : assert.equal(result.signal, "SIGKILL", message);

async function prepared(t, options) {
  const f = await relayStorageFixture(t, options);
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'test' });
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
  const first = await gateway.run('create_incident_ticket', relayTitle);
  assert.equal(first.status, 'NOT_DISPATCHED', JSON.stringify(first));
  assert.equal(first.reason, 'DELAYED', JSON.stringify(first));
  assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
  assert.equal(existsSync(f.requestPath()), true, 'base retained the real request before admission');
  return { ...f, operator, gateway };
}

async function operatorHandle(t, f, overrides = {}, host = f.hostDispatchNotStarted) {
  const handle = await openRelayOperator({
    ...f.local, session: f.operator.session, credential: f.operator.pair.credential,
    signHash: f.operator.signHash, storageBinding: f.binding(), ...overrides,
  }, { dispatchNotStarted: host });
  t.after(() => handle.close());
  return handle;
}
const storageRefusal = (reason) => (error) => error?.code === 'TRANSITION_REJECTED' && error.detail?.reason === reason;
const hostStorageRefusal = (error) => error?.code === 'TRANSITION_REJECTED' && error.detail?.reason === 'HOST_PRECONDITION_REFUSED' && error.detail?.hostCode === 'STORAGE_UNAVAILABLE';
const invokeAwait = 'execution/localExecutionWithHooks/run/coordinator.invoke:1';
// Core has distinct existing invoke awaits for resumed and fresh admissions
// (execution.ts:475/540). Both are immediately before the real V1 boundary.
const freshInvokeAwait = 'execution/localExecutionWithHooks/run/coordinator.invoke:2';
const matchesAwait = (name, seam) => name === seam || seam === invokeAwait && name === freshInvokeAwait;
const firstBarrier = (f, storage = f.config.storage) => join(storage, 'barriers', f.operationId.split(':')[1], 'barrier-0.json');
const rowsFor = (f, type) => f.state().events.filter((event) => event.type === type && event.data.intentId === f.operationId);

/** Park a real run at an existing unlocked await; no production seam or state is supplied. */
async function parkGatewayRun(gateway, seam) {
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  let reached = false;
  setH2AwaitHook((name) => {
    if (matchesAwait(name, seam) && !reached) { reached = true; entered.resolve(); return release.promise; }
  });
  const run = gateway.run('create_incident_ticket', relayTitle);
  try {
    await Promise.race([entered.promise, run.then((answer) => assert.fail(`run did not reach ${seam}: ${JSON.stringify(answer)}`))]);
    return { run, release: () => release.resolve() };
  } catch (error) { release.resolve(); throw error; }
  finally { setH2AwaitHook(undefined); }
}

async function moveParkedRun(parked, seam, observe = () => {}) {
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  let reached = false;
  setH2AwaitHook((name) => {
    observe(name);
    if (matchesAwait(name, seam) && !reached) { reached = true; entered.resolve(); return release.promise; }
  });
  parked.release();
  try {
    await Promise.race([entered.promise, parked.run.then((answer) => assert.fail(`run did not reach ${seam}: ${JSON.stringify(answer)}`))]);
    return { run: parked.run, release: () => release.resolve() };
  } catch (error) { release.resolve(); throw error; }
  finally { setH2AwaitHook(undefined); }
}

function acceptCut(f, bytes) {
  writeFileSync(f.local.historyFile, bytes);
  const accepted = openHistoryStore(f.local.historyFile, {
    acceptRollback: true, signer: loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile)), witness: false,
  });
  accepted.close();
}

async function runThroughInvoke(gateway) {
  let invokes = 0;
  setH2AwaitHook((name) => { if (matchesAwait(name, invokeAwait)) invokes++; });
  try { return { answer: await gateway.run('create_incident_ticket', relayTitle), invokes }; }
  finally { setH2AwaitHook(undefined); }
}

async function issueActualPermit(f, storage = f.config.storage, configFile = f.configFile) {
  const config = readGatewayConfig(configFile), binding = storageBindingOf(config);
  assert.equal(config.historyFile, f.local.historyFile); assert.equal(config.storage, storage);
  const reader = openHistoryStore(f.local.historyFile, { inspect: true, witness: false, validateLikeWriter: true });
  let records;
  try {
    reader.withExclusiveWriter(() => {
      const state = reader.state(), admission = state.intentAdmissions.get(f.operationId);
      assert.ok(admission);
      records = openRecordLookup({ storage, historyId: state.eventHistoryHashes[0], slot: binding.slot,
        lease: false, allowance: () => state.intentAdmissions.size, state: () => state });
      // Actual fixture side-file setup uses the same history writer lock and
      // packed-aware presence predicate. No signed-state or absence fabrication.
      createAmbiguousStop(storage, { version: 'irontrellis-mcp-ambiguous/1', operationId: f.operationId,
        historyId: state.eventHistoryHashes[0], admissionEventId: admission.admissionEventId,
        admissionHead: admission.admissionHead, reason: 'ACCOUNTING_OR_AUTHORITY_UNAVAILABLE' },
      operationId => records.attemptPresent(operationId));
    });
  } finally { try { records?.release(); } finally { reader.close(); } }
  const issued = await reconcileFencedAdmission({ configFile, operationId: f.operationId, allowPossibleSecondSend: true });
  assert.equal(issued.status, 'AMBIGUOUS_STOP_CLEARED', JSON.stringify(issued));
  return join(storage, `${f.operationId.split(':')[1]}.recovery-permit.json`);
}

// r4 AT110(n), SPEC6.6: the retained-request check follows the pure confirm
// inside submit, before the barrier or durable dispatch start.
test('AT-110(n): losing the retained request immediately before V1 leaves no barrier or attempt; restoring it permits one send', async (t) => {
  const f = await prepared(t, { label: 'request-before-v1' });
  f.persist();
  const parked = await parkGatewayRun(f.gateway, invokeAwait);
  const request = f.requestPath(), held = `${request}.held-before-v1`;
  try {
    assert.equal(f.state().relays.get(f.operationId).status, 'ANCHORED');
    assert.equal(existsSync(firstBarrier(f)), false);
    renameSync(request, held);
    parked.release();
    const refused = await parked.run;
    assert.equal(refused.status, 'OUTCOME_UNKNOWN', JSON.stringify(refused)); // this run sent nothing, but during the wait another process may have sent the job, and its files may be lost together with the request
    assert.equal(refused.reason, 'RELAY_STORAGE_MISMATCH');
    assert.equal(existsSync(firstBarrier(f)), false);
    assert.equal(existsSync(f.paths().attempt), false);
    assert.equal(f.countCalls(), 0);
    renameSync(held, request);
    const resumed = await f.gateway.run('create_incident_ticket', relayTitle);
    assert.equal(resumed.status, 'RESPONSE_RETAINED', JSON.stringify(resumed));
    assert.equal(f.countCalls(), 1);
  } finally {
    if (existsSync(held)) renameSync(held, request);
    parked.release(); await parked.run;
  }
});

for (const timing of ['before-register', 'waiting-report']) {
  const letter = timing === 'before-register' ? 'a' : 'b';
  test(`AT-113 Gateway(${letter}): a parked ${timing} run cannot extend or send a replacement admission after accepted rollback`, { timeout: 20_000 }, async (t) => {
    const f = await relayStorageFixture(t, { label: `rollback-${timing}` }), operator = await f.installOperator();
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'test' });
    const old = await f.open({ relay: { expiresAfterMs: 60_000 } }), beforeAdmission = f.historyBytes();
    const parked = await parkGatewayRun(old, timing === 'before-register' ? 'gateway/relay-await-001' : 'gateway/await-018');
    try {
      const oldAdmission = structuredClone(f.state().intentAdmissions.get(f.operationId));
      assert.ok(oldAdmission);
      acceptCut(f, beforeAdmission);
      await f.owner.createRole({ id: `after-accepted-${timing}` });
      const fresh = await f.open({ relay: { expiresAfterMs: 60_000 } });
      const pending = await fresh.run('create_incident_ticket', relayTitle);
      assert.equal(pending.reason, 'DELAYED', JSON.stringify(pending));
      const newAdmission = f.state().intentAdmissions.get(f.operationId);
      assert.notEqual(newAdmission.admissionEventId, oldAdmission.admissionEventId);
      const replacement = structuredClone(f.state().relays.get(f.operationId));
      assert.equal(replacement.status, 'PENDING');
      f.persist();
      const beforeOld = f.historyBytes();
      parked.release();
      const refused = await parked.run;
      assert.equal(refused.status, 'NOT_DISPATCHED', JSON.stringify(refused));
      if (letter === 'a') assert.equal(refused.reason, 'ANCHORED_ADMISSION_MISSING');
      else assert.ok(['ANCHORED_ADMISSION_MISSING', 'ADMISSION_MISMATCH'].includes(refused.reason), JSON.stringify(refused));
      assert.deepEqual(f.historyBytes(), beforeOld, 'the old run writes nothing on the replacement history');
      assert.deepEqual(f.state().relays.get(f.operationId), replacement);
      assert.equal(rowsFor(f, 'RELAY_RESULT_RECORDED').length, 0);
      assert.equal(existsSync(f.paths().attempt), false);
      assert.equal(f.countCalls(), 0);
      const sent = await fresh.run('create_incident_ticket', relayTitle);
      assert.equal(sent.status, 'RESPONSE_RETAINED', JSON.stringify(sent));
      assert.equal(f.countCalls(), 1);
    } finally { parked.release(); await parked.run; }
  });
}

test('AT-113 Gateway(c): an unaccepted cut while a real run is parked refuses without changing the cut bytes', { timeout: 15_000 }, async (t) => {
  const f = await relayStorageFixture(t, { label: 'rollback-unaccepted' }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'test' });
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } }), cut = f.historyBytes();
  const parked = await parkGatewayRun(gateway, 'gateway/relay-await-001');
  try {
    assert.ok(f.state().intentAdmissions.get(f.operationId));
    writeFileSync(f.local.historyFile, cut);
    parked.release();
    const refused = await parked.run;
    assert.notEqual(refused.status, 'RESPONSE_RETAINED', JSON.stringify(refused));
    t.diagnostic(`Unaccepted-cut refusal: ${JSON.stringify({ status: refused.status, reason: refused.reason, detail: refused.detail })}`);
    assert.deepEqual(f.historyBytes(), cut, 'no append to an unaccepted cut');
    assert.equal(existsSync(f.paths().attempt), false);
    assert.equal(f.countCalls(), 0);
  } finally { parked.release(); await parked.run; }
});

// r4 AT111(a,b,g), SPEC6.6: B has anchoring but no relay binding. A real
// Core invoke is required; a pre-hook refusal does not prove submit's guard.
for (const kind of ['HELD', 'CANCELLED']) {
  test(`AT-111(${kind === 'HELD' ? 'a' : 'b'},g): a relay-off handle reaches V1 and obeys the actual ${kind} chain`, { timeout: 20_000 }, async (t) => {
    const f = await prepared(t, { label: `relay-off-${kind.toLowerCase()}` });
    f.persist();
    const parked = await parkGatewayRun(f.gateway, invokeAwait);
    try {
      assert.equal(f.state().relays.get(f.operationId).status, 'ANCHORED');
      const operator = await operatorHandle(t, f);
      await operator.record({ intentId: f.operationId, kind, commandId: `relay-off-${kind}`, reason: 'test' });
      f.persist();
      const off = await f.open({ relay: undefined }), beforeRows = f.state().events.filter((e) => e.type.startsWith('RELAY_')).map((e) => e.id);
      const refusal = kind === 'HELD' ? 'RELAY_HELD' : 'RELAY_CANCELLED';
      for (let repeat = 0; repeat < (kind === 'HELD' ? 1 : 2); repeat++) {
        const { answer, invokes } = await runThroughInvoke(off);
        assert.equal(invokes, 1, 'relay-off handle must reach actual invoke/submit');
        assert.equal(answer.status, 'NOT_DISPATCHED', JSON.stringify(answer));
        assert.equal(answer.reason, refusal);
        assert.equal(existsSync(f.paths().barrier), false);
        assert.equal(existsSync(f.paths().attempt), false);
        assert.equal(f.countCalls(), 0);
      }
      assert.deepEqual(f.state().events.filter((e) => e.type.startsWith('RELAY_')).map((e) => e.id), beforeRows);
      if (kind === 'HELD') {
        await operator.record({ intentId: f.operationId, kind: 'RELEASED', commandId: 'relay-off-release', reason: 'test' });
        f.persist();
        const sent = await off.run('create_incident_ticket', relayTitle);
        assert.equal(sent.status, 'RESPONSE_RETAINED', JSON.stringify(sent));
        assert.equal(f.countCalls(), 1);
      }
      parked.release();
      const original = await parked.run;
      t.diagnostic(`Original A after B: ${JSON.stringify({ status: original.status, reason: original.reason })}`);
      assert.equal(f.countCalls(), kind === 'HELD' ? 1 : 0);
    } finally { parked.release(); await parked.run; }
  });
}

test('AT-111(c,g): a relay-off handle reaches V1 with a report but cannot send a real PENDING chain', async (t) => {
  const f = await prepared(t, { label: 'relay-off-pending' });
  f.persist();
  const off = await f.open({ relay: undefined }), before = f.historyBytes();
  const { answer, invokes } = await runThroughInvoke(off);
  assert.equal(invokes, 1);
  assert.equal(answer.status, 'NOT_DISPATCHED', JSON.stringify(answer));
  assert.equal(answer.reason, 'RELAY_NOT_ANCHORED');
  assert.equal(rowsFor(f, 'RELAY_RESULT_RECORDED').length, 0);
  assert.equal(existsSync(f.paths().barrier), false);
  assert.equal(existsSync(f.paths().attempt), false);
  assert.equal(f.countCalls(), 0);
  assert.deepEqual(f.historyBytes(), before);
});

test('AT-111(d,g): a relay-off handle reaches V1 and refuses a genuinely EXPIRED chain', async (t) => {
  const f = await prepared(t, { label: 'relay-off-expired' });
  await f.gateway.close();
  const now = Math.max(Date.now(), f.state().head.canonicalTime, f.state().relays.get(f.operationId).expiresAt + 1);
  const local = { ...f.local, now: () => now };
  const shared = await openGatewaySharedCore({ ...local, connectorSigner: f.connectorSigner,
    storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  try { await shared.recording().connector.recordRelayExpired({ intentId: f.operationId }); }
  finally { await shared.close(); }
  assert.equal(f.state().relays.get(f.operationId).status, 'EXPIRED');
  f.persist();
  const off = await f.open({ local, relay: undefined }), before = f.historyBytes();
  const { answer, invokes } = await runThroughInvoke(off);
  assert.equal(invokes, 1);
  assert.equal(answer.status, 'NOT_DISPATCHED', JSON.stringify(answer));
  assert.equal(answer.reason, 'ANCHOR_EXPIRED');
  assert.equal(existsSync(f.paths().barrier), false);
  assert.equal(existsSync(f.paths().attempt), false);
  assert.equal(f.countCalls(), 0);
  assert.deepEqual(f.historyBytes(), before);
});

test('AT-111(e): a relay-off handle with no chain retains base delayed-then-dispatch behavior', async (t) => {
  const f = await relayStorageFixture(t, { label: 'relay-off-no-chain' });
  const off = await f.open({ relay: undefined });
  assert.equal((await off.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
  assert.equal(f.state().relays.has(f.operationId), false);
  f.persist();
  const sent = await off.run('create_incident_ticket', relayTitle);
  assert.equal(sent.status, 'RESPONSE_RETAINED', JSON.stringify(sent));
  assert.equal(f.countCalls(), 1);
  assert.equal(f.state().relays.has(f.operationId), false);
});

test('AT-111(f): a no-anchoring handle using an actual owner recovery permit reaches V1 and refuses HELD', { timeout: 20_000 }, async (t) => {
  const f = await prepared(t, { label: 'unanchored-held-permit' });
  f.persist();
  const parked = await parkGatewayRun(f.gateway, invokeAwait);
  try {
    assert.equal(f.state().relays.get(f.operationId).status, 'ANCHORED');
    const operator = await operatorHandle(t, f);
    await operator.record({ intentId: f.operationId, kind: 'HELD', commandId: 'unanchored-held', reason: 'test' });
    const permit = await issueActualPermit(f);
    assert.equal(existsSync(permit), true);
    const off = await f.open({ relay: undefined, anchoring: undefined }), before = f.historyBytes();
    const { answer, invokes } = await runThroughInvoke(off);
    t.diagnostic(`Supported permit path: ${JSON.stringify({ invokes, status: answer.status, reason: answer.reason })}`);
    assert.equal(invokes, 1, 'if base prevents submit, retain the failure for the r4 reachability ruling');
    assert.equal(answer.status, 'OUTCOME_UNKNOWN', JSON.stringify(answer));
    assert.equal(answer.reason, 'RELAY_HELD');
    assert.equal(existsSync(permit), true, 'refusal does not consume the actual permit');
    assert.equal(existsSync(f.paths().barrier), false);
    assert.equal(existsSync(f.paths().attempt), false);
    assert.equal(f.countCalls(), 0);
    assert.deepEqual(f.historyBytes(), before);
  } finally { parked.release(); await parked.run; }
});

// r4 AT110(c,h): retain each request through its gateway before either
// admission. Then move the actual runs to their unlocked real-row hooks.
for (const firstStorage of ['X', 'Z']) {
  test(`AT-110(c): both storages prepared the same call; ${firstStorage} wins and the other real relay run cannot extend its chain`, { timeout: 25_000 }, async (t) => {
    const f = await relayStorageFixture(t, { label: `two-storage-${firstStorage}` }), operator = await f.installOperator();
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'test' });
    const storageZ = join(f.directory, 'second-storage');
    mkdirSync(storageZ, { mode: 0o700 });
    const generationZ = await recordStorageRecovery(f.owner, f.local.historyFile, storageZ, { slot: 'attempts-2' });
    const gatewayX = await f.open({ relay: { expiresAfterMs: 60_000 } });
    const gatewayZ = await f.open({ storage: storageZ, storageId: generationZ.storageId,
      storageSlot: generationZ.storageSlot, relay: { expiresAfterMs: 60_000 } });
    const gates = [];
    try {
      let x = await parkGatewayRun(gatewayX, 'gateway/await-019'); gates.push(x);
      let z = await parkGatewayRun(gatewayZ, 'gateway/await-019'); gates.push(z);
      assert.equal(f.state().intentAdmissions.has(f.operationId), false, 'both real requests retained before admission');
      x = await moveParkedRun(x, 'gateway/relay-await-001'); gates.push(x);
      z = await moveParkedRun(z, 'gateway/relay-await-001'); gates.push(z);
      const declaration = f.state().intentDeclarations.get(f.operationId);
      assert.ok(declaration);
      assert.equal(existsSync(f.requestPath()), true);
      const retainedZ = join(storageZ, `${f.operationId.split(':')[1]}.request-${declaration.data.termsCommitment.slice(2)}.json`);
      assert.equal(existsSync(retainedZ), true);
      const winner = firstStorage === 'X' ? x : z, loser = firstStorage === 'X' ? z : x;
      const winnerStorage = firstStorage === 'X' ? f.config.storage : storageZ;
      const loserStorage = firstStorage === 'X' ? storageZ : f.config.storage;
      const ready = await moveParkedRun(winner, invokeAwait, (name) => { if (name === 'gateway/await-018') f.persist(); }); gates.push(ready);
      assert.equal(f.state().relays.get(f.operationId).status, 'ANCHORED');
      assert.equal(f.state().relays.get(f.operationId).storageId, firstStorage === 'X' ? f.binding().id : generationZ.storageId);
      const rowIds = f.state().events.filter((e) => e.type.startsWith('RELAY_')).map((e) => e.id);
      loser.release();
      const refused = await loser.run;
      assert.equal(refused.status, 'NOT_DISPATCHED', JSON.stringify(refused));
      assert.equal(refused.reason, 'RELAY_STORAGE_MISMATCH');
      assert.deepEqual(f.state().events.filter((e) => e.type.startsWith('RELAY_')).map((e) => e.id), rowIds);
      assert.equal(existsSync(dispatchPaths(loserStorage, f.operationId).barrier), false);
      assert.equal(existsSync(dispatchPaths(loserStorage, f.operationId).attempt), false);
      assert.equal(f.countCalls(), 0);
      ready.release();
      const sent = await ready.run;
      assert.equal(sent.status, 'RESPONSE_RETAINED', JSON.stringify(sent));
      assert.equal(existsSync(dispatchPaths(winnerStorage, f.operationId).attempt), true);
      assert.equal(f.countCalls(), 1);
    } finally { for (const gate of gates) gate.release(); await Promise.allSettled(gates.map((gate) => gate.run)); }
  });
}

test('AT-110(h): a second prepared gateway without relay reaches V1 but cannot dispatch the first storage chain', { timeout: 25_000 }, async (t) => {
  const f = await relayStorageFixture(t, { label: 'other-storage-relay-off' }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'test' });
  const storageZ = join(f.directory, 'relay-off-storage');
  mkdirSync(storageZ, { mode: 0o700 });
  const generationZ = await recordStorageRecovery(f.owner, f.local.historyFile, storageZ, { slot: 'attempts-2' });
  const on = await f.open({ relay: { expiresAfterMs: 60_000 } });
  const off = await f.open({ storage: storageZ, storageId: generationZ.storageId, storageSlot: generationZ.storageSlot, relay: undefined });
  const gates = [];
  try {
    let a = await parkGatewayRun(on, 'gateway/await-019'); gates.push(a);
    const b = await parkGatewayRun(off, 'gateway/await-019'); gates.push(b);
    assert.equal(f.state().intentAdmissions.has(f.operationId), false);
    a = await moveParkedRun(a, invokeAwait, (name) => { if (name === 'gateway/await-018') f.persist(); }); gates.push(a);
    assert.equal(f.state().relays.get(f.operationId).status, 'ANCHORED');
    const rowIds = f.state().events.filter((e) => e.type.startsWith('RELAY_')).map((e) => e.id);
    let invokes = 0;
    setH2AwaitHook((name) => { if (matchesAwait(name, invokeAwait)) invokes++; });
    let refused;
    try { b.release(); refused = await b.run; } finally { setH2AwaitHook(undefined); }
    assert.equal(invokes, 1);
    assert.equal(refused.status, 'NOT_DISPATCHED', JSON.stringify(refused));
    assert.equal(refused.reason, 'RELAY_STORAGE_MISMATCH');
    assert.deepEqual(f.state().events.filter((e) => e.type.startsWith('RELAY_')).map((e) => e.id), rowIds);
    assert.equal(existsSync(dispatchPaths(storageZ, f.operationId).barrier), false);
    assert.equal(existsSync(dispatchPaths(storageZ, f.operationId).attempt), false);
    assert.equal(f.countCalls(), 0);
    a.release();
    assert.equal((await a.run).status, 'RESPONSE_RETAINED');
    assert.equal(f.countCalls(), 1);
  } finally {
    setH2AwaitHook(undefined);
    for (const gate of gates) gate.release();
    await Promise.allSettled(gates.map((gate) => gate.run));
  }
});

test('AT-110(l): a no-anchoring permit handle on an unused folder of the same storage reaches submit but sends nothing', { timeout: 25_000 }, async (t) => {
  const f = await relayStorageFixture(t, { label: 'same-storage-unanchored' });
  const other = join(f.directory, 'unused-attempt-folder');
  mkdirSync(other, { mode: 0o700 });
  const publication = f.stageSecondFolderForTest(other);
  t.diagnostic(`F2 setup: ${JSON.stringify(publication)}`);
  const otherConfig = join(f.directory, 'second-folder.json');
  writeFileSync(otherConfig, `${JSON.stringify({ ...f.config, storage: other })}\n`, { mode: 0o600 });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'test' });
  const on = await f.open({ relay: { expiresAfterMs: 60_000 } });
  assert.equal((await on.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
  f.persist();
  const a = await parkGatewayRun(on, invokeAwait);
  try {
    assert.equal(f.state().relays.get(f.operationId).status, 'ANCHORED');
    const permit = await issueActualPermit(f, other, otherConfig);
    const off = await f.open({ storage: other, relay: undefined, anchoring: undefined });
    const before = f.historyBytes(), { answer, invokes } = await runThroughInvoke(off);
    t.diagnostic(`Second-folder supported permit path: ${JSON.stringify({ invokes, status: answer.status, reason: answer.reason })}`);
    assert.equal(invokes, 1, 'retain a base reachability failure for the explicit r4 proviso');
    assert.equal(answer.status, 'OUTCOME_UNKNOWN', JSON.stringify(answer));
    assert.equal(answer.reason, 'RELAY_STORAGE_MISMATCH');
    assert.equal(existsSync(dispatchPaths(other, f.operationId).barrier), false);
    assert.equal(existsSync(dispatchPaths(other, f.operationId).attempt), false);
    assert.equal(existsSync(permit), true);
    assert.equal(f.countCalls(), 0);
    assert.deepEqual(f.historyBytes(), before);
    a.release();
    assert.equal((await a.run).status, 'RESPONSE_RETAINED');
    assert.equal(f.countCalls(), 1);
  } finally { a.release(); await a.run; }
});

test('AT-057 A: process death after actual attempt creation cannot become a cancellation or remedy after recovery', { timeout: 45_000 }, async (t) => {
  const f = await prepared(t, { label: 'actual-crash-recovery' });
  f.persist();
  await f.gateway.close();
  const worker = [
    "import {readFileSync} from 'node:fs';",
    `import {createGateway} from ${JSON.stringify(new URL('../dist/gateway.js', import.meta.url).href)};`,
    `import {loadGatewayConfig} from ${JSON.stringify(new URL('../dist/config.js', import.meta.url).href)};`,
    `import {H2_TRACE} from ${JSON.stringify(new URL('../../core/test/support/seams-live.mjs', import.meta.url).href)};`,
    "const input=JSON.parse(readFileSync(0,'utf8'));",
    "const {options}=loadGatewayConfig(input.configFile);",
    "const anchoring={...input.anchoring,async readInstanceImmutables(){return input.immutables;}};",
    "const gateway=await createGateway({...options,anchoring,relay:{expiresAfterMs:60000}});",
    // Kill at the existing telemetry mark after the real synthetic upstream
    // returned and before #recordDisposition can append any dispatch evidence.
    "const record=H2_TRACE.record;H2_TRACE.record=entry=>{record(entry);if(entry.kind==='UPSTREAM_RETURN')process.kill(process.pid,'SIGKILL');};",
    "await gateway.run('create_incident_ticket',input.title);",
    "throw new Error('CRASH_POINT_NOT_REACHED');",
  ].join('\n');
  const { readInstanceImmutables: _callback, ...anchoring } = f.anchoring;
  const killed = spawnSync(process.execPath, ['--conditions=irontrellis-test', '--input-type=module', '-e', worker], {
    cwd: fileURLToPath(new URL('..', import.meta.url)), encoding: 'utf8', timeout: 20_000,
    input: JSON.stringify({ configFile: f.configFile, anchoring, title: relayTitle, immutables: {
      destination: f.trustRoot.destination, namespaceId: f.trustRoot.namespaceId,
      publisher: f.manifest.publisher, chainId: f.manifest.chain.id, mode: 'CONSENSUS_VERIFIED',
    } }),
  });
  killedBySignal(killed, killed.stderr);
  assert.equal(existsSync(f.paths().attempt), true, 'the crash retained the actual V1-created attempt');
  const before = f.state();
  assert.equal(before.relays.get(f.operationId).status, 'ANCHORED');
  assert.equal(before.intentConsumptions.has(f.operationId), false);
  assert.equal(before.intentOutcomeStates.has(f.operationId), false);
  const observedCalls = f.countCalls();
  assert.equal(observedCalls, 1, 'the external oracle saw the send that the signed history cannot yet prove');
  f.replaceStorage(); await f.recover();
  const afterRecovery = f.historyBytes();
  const cli = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
  for (const command of ['cancel', 'hold', 'release', 'reschedule']) {
    const extra = command === 'reschedule' ? ['--expires-at', new Date(Date.now() + 60_000).toISOString()] : ['--reason', 'test'];
    const result = spawnSync(process.execPath, ['--conditions=irontrellis-test', cli, `relay-${command}`,
      '--config', f.configFile, '--operation', f.operationId, '--command-id', `after-crash-${command}`,
      '--operator-session', f.operator.session, '--operator-key', f.operator.keyFile, ...extra], {
      encoding: 'utf8', timeout: 10_000,
    });
    assert.equal(result.status, 2, result.stderr || result.stdout);
    const answer = JSON.parse(result.stdout.trim());
    assert.equal(answer.status, 'REFUSED'); assert.equal(answer.reason, 'STORAGE_RECOVERED');
    assert.equal(answer.written, false);
  }
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
  const normal = await gateway.relayQueue(), recovered = await gateway.relayQueue({ recovered: true });
  assert.equal(normal.rows.some((row) => row.intentId === f.operationId), false);
  assert.equal(normal.counts.storageRecovered, 1); assert.ok(normal.recoveredNote);
  assert.equal(recovered.rows[0].status, 'ANCHORED');
  assert.equal(recovered.rows[0].storageState, 'RECOVERED');
  assert.equal(recovered.rows[0].attemptPresent, null); assert.deepEqual(recovered.rows[0].remedies, []);
  const answer = await gateway.run('create_incident_ticket', relayTitle);
  assert.equal(answer.status, 'OUTCOME_UNKNOWN', JSON.stringify(answer));
  assert.equal(answer.reason, 'STORAGE_RECOVERED');
  assert.equal(f.countCalls(), observedCalls);
  assert.deepEqual(f.historyBytes(), afterRecovery, 'no CLI compensation, sweep or call writes after recovery');
});

test('AT-057/112: recorded recovery freezes actual relay rows and every configured/history-only view offers no remedy', async (t) => {
  const f = await prepared(t, { label: 'recovered-queue' });
  f.replaceStorage();
  await f.recover();
  const afterRecovery = f.historyBytes(), record = structuredClone(f.state().relays.get(f.operationId));
  let signs = 0;
  const operator = await operatorHandle(t, f, { signHash(hash) { signs++; return f.operator.signHash(hash); } });
  for (const kind of ['CANCELLED', 'HELD', 'RELEASED', 'RESCHEDULED']) {
    await assert.rejects(operator.record({ intentId: f.operationId, kind, commandId: `recovered-${kind}`, reason: kind === 'RESCHEDULED' ? 'operator' : 'test', ...(kind === 'RESCHEDULED' ? { expiresAt: Date.now() + 30_000 } : {}) }), storageRefusal('RELAY_STORAGE_RECOVERED'));
  }
  assert.equal(signs, 0);
  const normal = await f.gateway.relayQueue();
  assert.equal(normal.rows.some((row) => row.intentId === f.operationId), false);
  assert.equal(normal.counts.storageRecovered, 1);
  assert.ok(normal.recoveredNote);
  const embedded = await f.gateway.relayQueue({ recovered: true });
  const configured = await relayQueue({ configFile: f.configFile }, { recovered: true });
  const historyOnly = await relayQueue({ historyFile: f.local.historyFile }, { recovered: true });
  for (const view of [embedded, configured, historyOnly]) {
    assert.equal(view.rows.length, 1, JSON.stringify(view));
    const row = view.rows[0];
    assert.equal(row.reasonCode, 'STORAGE_RECOVERED');
    assert.equal(row.storageState, 'RECOVERED');
    assert.equal(row.attemptPresent, null);
    assert.equal(row.remedyNote, null);
    assert.deepEqual(row.remedies, []);
    assert.equal(row.status, record.status); assert.equal(row.held, record.held);
  }
  const answer = await f.gateway.run('create_incident_ticket', relayTitle);
  assert.equal(answer.status, 'OUTCOME_UNKNOWN', JSON.stringify(answer));
  assert.equal(answer.reason, 'STORAGE_RECOVERED');
  assert.equal(f.countCalls(), 0);
  assert.deepEqual(f.historyBytes(), afterRecovery, 'no compensation or sweep append after recovery');
});

test('AT-057(b): unrecorded folder loss is UNVERIFIED and cannot authorize a compensation', async (t) => {
  const f = await prepared(t, { label: 'unrecorded-loss' });
  f.replaceStorage();
  const before = f.historyBytes(), operator = await operatorHandle(t, f);
  await assert.rejects(operator.record({ intentId: f.operationId, kind: 'CANCELLED', reason: 'test', commandId: 'folder-lost' }), hostStorageRefusal);
  const view = await f.gateway.relayQueue();
  assert.equal(view.storage.state, 'UNVERIFIED');
  assert.equal(view.counts.unregistered, null);
  const row = view.rows.find((value) => value.intentId === f.operationId);
  assert.ok(row); assert.equal(row.storageState, 'UNVERIFIED');
  assert.equal(row.attemptPresent, null); assert.equal(row.remedyNote, 'STORAGE_UNVERIFIED');
  assert.deepEqual(row.remedies, []); assert.deepEqual(f.historyBytes(), before);
});

test('AT-057(c): folder identity changes after operator prechecks but before append are checked under the lock', { timeout: 15_000 }, async (t) => {
  const f = await prepared(t, { label: 'folder-during-sign' });
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  const operator = await operatorHandle(t, f, { async signHash(hash) { entered.resolve(); await release.promise; return f.operator.signHash(hash); } });
  const pending = operator.record({ intentId: f.operationId, kind: 'CANCELLED', reason: 'test', commandId: 'replace-during-sign' });
  const refused = assert.rejects(pending, hostStorageRefusal);
  await entered.promise;
  f.replaceStorage();
  const before = f.historyBytes();
  release.resolve(); await refused;
  assert.deepEqual(f.historyBytes(), before);
  assert.equal(f.state().relays.get(f.operationId).status, 'PENDING');
});

test('AT-057(d): recorded recovery freezes the chain even when the original folder and attempt file remain', async (t) => {
  const f = await prepared(t, { label: 'intact-recovered' });
  writeFileSync(f.paths().attempt, '{"synthetic":"attempt present"}\n', { mode: 0o600, flag: 'wx' });
  await f.recover();
  assert.equal(existsSync(f.paths().attempt), true);
  const operator = await operatorHandle(t, f), before = f.historyBytes();
  await assert.rejects(operator.record({ intentId: f.operationId, kind: 'CANCELLED', reason: 'test', commandId: 'intact-recovered' }), storageRefusal('RELAY_STORAGE_RECOVERED'));
  assert.equal((await f.gateway.relayQueue({ recovered: true })).rows[0].reasonCode, 'STORAGE_RECOVERED');
  assert.deepEqual(f.historyBytes(), before);
});

test('AT-110(j): an unused folder of the same signed storage cannot compensate a call it did not prepare', async (t) => {
  // Convention14 permits a manual F2 before admission when hardened base refuses publication.
  const f = await relayStorageFixture(t, { label: 'same-id-other-folder' });
  const other = join(f.directory, 'second-attempt-folder');
  mkdirSync(other, { mode: 0o700 });
  const publication = f.stageSecondFolderForTest(other);
  t.diagnostic(`F2 setup: ${JSON.stringify(publication)}`);
  const operatorIdentity = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operatorIdentity.session, reason: 'test' });
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 } });
  await gateway.run('create_incident_ticket', relayTitle);
  assert.equal(existsSync(f.requestPath()), true);
  const bound = { ...f, operator: operatorIdentity }, before = f.historyBytes();
  const otherHost = dispatchNotStartedFor({ historyFile: f.local.historyFile, storage: other, storageBinding: f.binding(), domain: f.local.domain });
  const wrong = await operatorHandle(t, bound, {}, otherHost);
  await assert.rejects(wrong.record({ intentId: f.operationId, kind: 'CANCELLED', reason: 'test', commandId: 'wrong-folder' }), hostStorageRefusal);
  assert.deepEqual(f.historyBytes(), before);
  const right = await operatorHandle(t, bound);
  await right.record({ intentId: f.operationId, kind: 'CANCELLED', reason: 'test', commandId: 'right-folder' });
  assert.equal(f.state().relays.get(f.operationId).status, 'CANCELLED');
});

test('AT-110(m): losing the retained request while SIGN is parked cannot append an operator row', { timeout: 15_000 }, async (t) => {
  const f = await prepared(t, { label: 'request-during-sign' });
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  let parked = true;
  const operator = await operatorHandle(t, f, { async signHash(hash) { if (parked) { entered.resolve(); await release.promise; } return f.operator.signHash(hash); } });
  const input = { intentId: f.operationId, kind: 'CANCELLED', reason: 'test', commandId: 'same-command-after-request-restored' };
  const pending = operator.record(input), refused = assert.rejects(pending, hostStorageRefusal);
  await entered.promise;
  const request = f.requestPath(), held = `${request}.held-by-test`, before = f.historyBytes();
  renameSync(request, held); release.resolve(); await refused;
  assert.deepEqual(f.historyBytes(), before);
  renameSync(held, request); parked = false;
  const answer = await operator.record(input);
  assert.equal(f.state().relays.get(f.operationId).lastEventId, answer.eventId);
});

/** Seed real history through the shared Core producer without exceeding prepareJobs'32-job bound. */
async function sweepFixture(t, label, { missingRequests = 0, excludedChains = false } = {}) {
  const f = await relayStorageFixture(t, { label }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'test' });
  const excluded = [];
  if (excludedChains) {
    const own = await openRelayProducer({ owner: f.owner, local: f.local, connectorSigner: f.connectorSigner,
      storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
    try {
      const operation = retainRelayOperation(f, 'old-recovered-chain');
      await own.seedPending(operation, { expiresAt: f.local.now() + 1_000 });
      excluded.push(operation.intentId);
    } finally { await own.close(); }
    await f.recover();
    const storage = join(f.directory, 'other-sweep-storage');
    mkdirSync(storage, { mode: 0o700 });
    const generation = await recordStorageRecovery(f.owner, f.local.historyFile, storage, { slot: 'other-attempts' });
    const binding = { id: generation.storageId, slot: generation.storageSlot };
    const other = await openRelayProducer({ owner: f.owner, local: f.local, connectorSigner: f.connectorSigner, storageBinding: binding,
      relayDispatchNotStarted: dispatchNotStartedFor({ historyFile: f.local.historyFile, storage, storageBinding: binding, domain: f.local.domain }) });
    try {
      const operation = retainRelayOperation({ local: f.local, config: { ...f.config, storage } }, 'other-storage-chain');
      await other.seedPending(operation, { expiresAt: f.local.now() + 1_000 });
      excluded.push(operation.intentId);
    } finally { await other.close(); }
  }
  const config = f.config, ticket = config.operations.find((operation) => operation.name === 'create_incident_ticket');
  assert.ok(ticket);
  const total = 80 + missingRequests;
  const operations = Array.from({ length: 3 }, (_, index) => ({
    ...ticket, name: `relay_sweep_call_${index}`, businessKey: `relay-sweep:${label}:unrelated:${index}`,
  }));
  assert.ok(operations.length <= 32, 'the production job bound is preserved');
  writeFileSync(f.configFile, `${JSON.stringify({ ...config, operations })}\n`, { mode: 0o600 });
  let now = Math.max(Date.now(), f.state().head.canonicalTime);
  // The gateway owns this captured clock; no global clock or owner configuration is changed.
  f.local.now = () => now;
  const signed = [];
  const options = {
    relay: { expiresAfterMs: 1_000 },
    connectorSigner: { session: f.connectorSigner.session, signHash(hash) { signed.push(hash); return f.connectorSigner.signHash(hash); } },
  };
  const ids = [], producer = await openRelayProducer({ owner: f.owner, local: f.local,
    connectorSigner: options.connectorSigner, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  try {
    for (let index = 0; index < total; index++) {
      const operation = retainRelayOperation(f, `sweep:${label}:${index}`);
      await producer.seedPending(operation, { expiresAt: now + 1_000 });
      const { intentId } = operation;
      ids.push(intentId);
      assert.equal(f.state().relays.get(intentId).status, 'PENDING');
      if (index < missingRequests) renameSync(f.requestPath(intentId), `${f.requestPath(intentId)}.not-in-this-folder`);
      else if (index < missingRequests + 70) writeFileSync(dispatchPaths(f.config.storage, intentId).attempt, '{}\n', { mode: 0o600, flag: 'wx' });
    }
  } finally { await producer.close(); }
  assert.equal(f.state().relays.size, total + excluded.length);
  const gateway = await f.open(options);
  signed.length = 0;
  const expired = () => f.owner.exportHistory().filter((event) => event.type === 'RELAY_COMPENSATION_RECORDED' && event.data.kind === 'EXPIRED');
  t.after(() => setH2AwaitHook(undefined));
  return { ...f, gateway, options, operations, ids, excluded, signed, expired, passDeadline() { now += 1_001; } };
}

test('AT-114(a): open-time sweep passes70 attempted chains without signing and expires the10 it can reach', { timeout: 90_000 }, async (t) => {
  const f = await sweepFixture(t, 'open-sweep');
  await f.gateway.close(); f.passDeadline();
  await f.open(f.options);
  const expired = f.expired();
  assert.equal(expired.length, 10);
  assert.equal(f.signed.length, 10, 'blocked chains never call the connector signer');
  assert.deepEqual(new Set(expired.map((event) => event.data.intentId)), new Set(f.ids.slice(70)));
  for (const intentId of f.ids.slice(0, 70)) assert.equal(f.state().relays.get(intentId).status, 'PENDING');
});

test('AT-114(b): an in-call cursor gets past64 blocked chains and completes the next16 over two more calls', { timeout: 90_000 }, async (t) => {
  const f = await sweepFixture(t, 'call-sweep');
  f.passDeadline();
  // A fresh qualifying report is produced only after each unrelated call is admitted.
  setH2AwaitHook((name) => { if (name === 'gateway/await-018') f.persist(); });
  const expected = [0, 8, 10];
  for (let pass = 0; pass < 3; pass++) {
    const result = await f.gateway.run(f.operations[pass].name, relayTitle);
    assert.equal(result.status, 'RESPONSE_RETAINED', JSON.stringify(result));
    assert.equal(f.expired().length, expected[pass]);
  }
  assert.equal(f.countCalls(), 3);
  assert.equal(f.signed.length, 16, '10 expiry rows plus three unrelated intent/ANCHORED pairs; no blocked signing');
  const view = await f.gateway.relayQueue();
  for (const intentId of f.ids.slice(0, 70)) {
    const row = view.rows.find((entry) => entry.intentId === intentId);
    assert.ok(row); assert.equal(row.reasonCode, 'DISPATCH_STARTED');
  }
});

test('AT-114(d): restarting after the first blocked pass lets the new open-time pass finish10 expiry rows', { timeout: 90_000 }, async (t) => {
  const f = await sweepFixture(t, 'restart-sweep');
  f.passDeadline();
  setH2AwaitHook((name) => { if (name === 'gateway/await-018') f.persist(); });
  const first = await f.gateway.run(f.operations[0].name, relayTitle);
  assert.equal(first.status, 'RESPONSE_RETAINED', JSON.stringify(first));
  assert.equal(f.expired().length, 0);
  setH2AwaitHook(undefined);
  await f.gateway.close();
  await f.open(f.options);
  assert.equal(f.expired().length, 10);
  assert.equal(f.signed.length, 12, 'one unrelated intent/result pair, then10 expiry signatures');
});

test('AT-114(e):10 missing retained requests cannot starve the10 expirable chains behind70 attempts', { timeout: 90_000 }, async (t) => {
  const f = await sweepFixture(t, 'requestless-sweep', { missingRequests: 10 });
  await f.gateway.close(); f.passDeadline();
  const reopened = await f.open(f.options);
  assert.equal(f.expired().length, 10);
  assert.equal(f.signed.length, 10, 'neither absent-request nor attempted chains are signed');
  assert.deepEqual(new Set(f.expired().map((event) => event.data.intentId)), new Set(f.ids.slice(80)));
  const view = await reopened.relayQueue();
  for (const intentId of f.ids.slice(0, 10)) {
    const row = view.rows.find((entry) => entry.intentId === intentId);
    assert.ok(row); assert.equal(row.storageState, 'OTHER'); assert.deepEqual(row.remedies, []);
  }
});

test('AT-114(c): overdue chains of another storage or an older recovered generation are excluded from this sweep', { timeout: 90_000 }, async (t) => {
  const f = await sweepFixture(t, 'excluded-sweep', { excludedChains: true });
  await f.gateway.close(); f.passDeadline();
  const probe = await openRelayProducer({ owner: f.owner, local: f.local, connectorSigner: f.connectorSigner,
    storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  try {
    const view = probe.shared.inspectRelayLog({ now: f.local.now() });
    for (const intentId of f.excluded) assert.equal(view.overdue.some((row) => row.intentId === intentId), false);
  } finally { await probe.close(); }
  await f.open(f.options);
  assert.equal(f.expired().length, 10); assert.equal(f.signed.length, 10);
  for (const intentId of f.excluded) assert.equal(f.state().relays.get(intentId).status, 'PENDING');
});

test('AT-112: six real open states recover together; expired and unregistered items do not become recovered waits', { timeout: 90_000 }, async (t) => {
  const gates = [], pending = [];
  let operator;
  const f = await relayStorageFixture(t, { label: 'six-recovered-states' }), identity = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: identity.session, reason: 'test' });
  const config = f.config, ticket = config.operations.find((operation) => operation.name === 'create_incident_ticket');
  assert.ok(ticket);
  const operations = Array.from({ length: 10 }, (_, index) => ({ ...ticket, name: `queue_state_${index}`, businessKey: `queue-state:${index}` }));
  const ids = operations.map((operation) => operationIdentity(f.local.domain, operation.businessKey));
  writeFileSync(f.configFile, `${JSON.stringify({ ...config, operations })}\n`, { mode: 0o600 });
  let now = Math.max(Date.now(), f.state().head.canonicalTime);
  f.local.now = () => now;
  const relay = { expiresAfterMs: 60_000 };
  async function parkAnchored(index) {
    const gateway = await f.open({ relay });
    assert.equal((await gateway.run(operations[index].name, relayTitle)).reason, 'DELAYED');
    f.persist();
    const entered = Promise.withResolvers(), release = Promise.withResolvers();
    gates.push(release);
    let parked = false;
    setH2AwaitHook((name) => {
      if (name === 'execution/localExecutionWithHooks/run/coordinator.invoke:1' && !parked) {
        parked = true; entered.resolve(); return release.promise;
      }
    });
    const run = gateway.run(operations[index].name, relayTitle);
    pending.push(run);
    await Promise.race([entered.promise, run.then((answer) => assert.fail(`the ANCHORED run did not park: ${JSON.stringify(answer)}`))]);
    assert.equal(f.state().relays.get(ids[index]).status, 'ANCHORED');
    setH2AwaitHook(undefined);
  }
  try {
    const normal = await f.open({ relay }), short = await f.open({ relay: { expiresAfterMs: 1_000 } });
    for (const index of [0, 2]) assert.equal((await normal.run(operations[index].name, relayTitle)).reason, 'DELAYED');
    for (const index of [1, 6]) assert.equal((await short.run(operations[index].name, relayTitle)).reason, 'DELAYED');
    operator = await operatorHandle(t, { ...f, operator: identity });
    await operator.record({ intentId: ids[2], kind: 'HELD', commandId: 'pending-held', reason: 'test' });
    const withoutRelay = await f.open({ relay: undefined });
    assert.equal((await withoutRelay.run(operations[7].name, relayTitle)).reason, 'DELAYED');
    assert.equal(f.state().relays.has(ids[7]), false, 'the real admission has no relay row');
    await parkAnchored(3);
    await parkAnchored(4);
    await operator.record({ intentId: ids[4], kind: 'HELD', commandId: 'anchored-held', reason: 'test' });
    await parkAnchored(5);
    writeFileSync(dispatchPaths(f.config.storage, ids[5]).attempt, '{}\n', { mode: 0o600, flag: 'wx' });
    now += 1_001;
    const shared = await openGatewaySharedCore({ ...f.local, connectorSigner: f.connectorSigner, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
    try { await shared.recording().connector.recordRelayExpired({ intentId: ids[6] }); }
    finally { await shared.close(); }
    const records = new Map(ids.slice(0, 6).map((intentId) => [intentId, structuredClone(f.state().relays.get(intentId))]));
    assert.equal(f.state().relays.get(ids[6]).status, 'EXPIRED');
    // The owner has its real clock; wait only when needed so the signed recovery
    // is not timestamped before the gateway's captured deterministic clock.
    const clockGap = now - Date.now();
    if (clockGap > 0) await new Promise((resolve) => setTimeout(resolve, clockGap));
    f.replaceStorage(); await f.recover();
    now = Math.max(now, Date.now(), f.state().head.canonicalTime);
    for (const gate of gates) gate.resolve();
    await Promise.allSettled(pending);
    const current = await f.open({ relay });
    assert.equal((await current.run(operations[8].name, relayTitle)).reason, 'DELAYED');
    await parkAnchored(9);
    const view = await current.relayQueue();
    assert.deepEqual(view.counts, { open: 2, overdue: 0, unregistered: 0, storageRecovered: 6 });
    assert.ok(view.recoveredNote);
    assert.deepEqual(new Set(view.rows.map((row) => row.intentId)), new Set(ids.slice(8)));
    for (const row of view.rows) assert.equal(row.storageState, 'CURRENT');
    const recovered = await current.relayQueue({ recovered: true });
    assert.equal(recovered.rows.length, 6); assert.equal(recovered.next, null);
    for (const row of recovered.rows) {
      assert.equal(row.reasonCode, 'STORAGE_RECOVERED'); assert.equal(row.storageState, 'RECOVERED');
      assert.deepEqual(row.remedies, []); assert.equal(row.remedyNote, null);
      assert.equal(row.status, records.get(row.intentId).status); assert.equal(row.held, records.get(row.intentId).held);
    }
    const history = await relayQueue({ historyFile: f.local.historyFile }, { recovered: true });
    assert.equal(history.storage.state, 'NONE');
    assert.deepEqual(history.rows.map((row) => [row.intentId, row.reasonCode, row.storageState]), recovered.rows.map((row) => [row.intentId, row.reasonCode, row.storageState]));
    const liveHistory = await relayQueue({ historyFile: f.local.historyFile });
    for (const row of liveHistory.rows) { assert.equal(row.storageState, 'UNKNOWN'); assert.equal(row.remedyNote, 'ATTEMPT_UNKNOWN'); }
    const closed = await relayQueue({ historyFile: f.local.historyFile }, { operation: ids[6] });
    assert.equal(closed.rows[0].reasonCode, 'ANCHOR_EXPIRED');
    assert.equal(view.rows.some((row) => row.intentId === ids[7]), false);
    assert.equal(f.countCalls(), 0);
    // End the new parked run without introducing a synthetic send during cleanup.
    await operator.record({ intentId: ids[9], kind: 'HELD', commandId: 'cleanup-new-anchor', reason: 'test' });
  } finally {
    setH2AwaitHook(undefined);
    for (const gate of gates) gate.resolve();
    await Promise.allSettled(pending);
    await operator?.close();
  }
});

test('AT-112 recovered pagination:1030 actual signed admissions/intent rows return1024 then6 without duplicates', { timeout: 180_000 }, async (t) => {
  const f = await relayStorageFixture(t, { label: 'recovered-pagination' }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'test' });
  const producer = await openRelayProducer({ owner: f.owner, local: f.local,
    connectorSigner: f.connectorSigner, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  const expected = new Set();
  try {
    for (let index = 0; index < 1_030; index++) {
      const operation = retainRelayOperation(f, `page-${index}`);
      await producer.seedPending(operation);
      expected.add(operation.intentId);
    }
  } finally { await producer.close(); }
  await f.recover();
  const first = await relayQueue({ configFile: f.configFile }, { recovered: true });
  assert.equal(first.rows.length, 1_024);
  assert.equal(first.counts.storageRecovered, 1_030);
  assert.match(first.next, /^r:[0-9]+$/);
  const second = await relayQueue({ configFile: f.configFile }, { recovered: true, after: first.next });
  assert.equal(second.rows.length, 6); assert.equal(second.next, null);
  const rows = [...first.rows, ...second.rows];
  assert.equal(new Set(rows.map((row) => row.intentId)).size, 1_030);
  assert.deepEqual(new Set(rows.map((row) => row.intentId)), expected);
  for (const row of rows) {
    assert.equal(row.reasonCode, 'STORAGE_RECOVERED'); assert.equal(row.storageState, 'RECOVERED');
    assert.deepEqual(row.remedies, []);
  }
  for (let index = 1; index < rows.length; index++) assert.ok(rows[index].lastRecordPosition > rows[index - 1].lastRecordPosition);
  const normal = await relayQueue({ configFile: f.configFile });
  assert.equal(normal.rows.length, 0); assert.equal(normal.counts.open, 0);
  assert.equal(normal.counts.storageRecovered, 1_030); assert.ok(normal.recoveredNote);
});
