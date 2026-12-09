import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { startFakeWitness } from '../../core/test/helpers/fake-witness.mjs';
import { h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const stepAwait = 'execution/gatewaySharedCoreForStore/relayStep/work:1';
const invokeAwait = 'execution/localExecutionWithHooks/run/coordinator.invoke:1';
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
// Inspect local signed rows without requiring the deliberately failed remote
// witness to authorize this test's read-only observation.
const relayRows = (f, type) => f.state().events.filter((event) => event.type === type && event.data.intentId === f.operationId);
function assertKnownPrewrite(result, kind) {
  if (result.relayWrite !== undefined) {
    assert.equal(result.relayWrite.kind, kind);
    assert.equal(result.relayWrite.written, false, 'a known pre-write refusal must not become an UNKNOWN write');
  }
  if (result.status === 'OUTCOME_UNKNOWN') assert.equal(result.externalOutcome, 'NOT_PROVEN');
}

async function configured(t, { label, witnessed = false, connectorSignHash, expectedStickySplitViewClose = false } = {}) {
  const f = await relayStorageFixture(t, { label, expectedStickySplitViewClose });
  const operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'test' });
  let witness;
  if (witnessed) {
    witness = await startFakeWitness({ name: `relay-${label}` });
    f.addCleanup(() => witness.close());
    await f.owner.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: 'sync', requireOnOpen: true, cacheMs: 0 });
  }
  const connector = connectorSignHash === undefined ? f.connectorSigner : {
    session: f.connectorSigner.session,
    signHash: (hash) => connectorSignHash(hash, f.connectorSigner.signHash),
  };
  const gateway = await f.open({ relay: { expiresAfterMs: 60_000 }, connectorSigner: connector });
  t.after(() => setH2AwaitHook(undefined));
  return { ...f, gateway, operator, witness };
}

test('AT-096 W1: expired witness views renew before actual intent and ANCHORED writes, then dispatch once', { timeout: 30_000 }, async (t) => {
  const signedAt = [];
  let witness;
  const f = await configured(t, {
    label: 'healthy-witness', witnessed: true,
    connectorSignHash(hash, sign) { signedAt.push(witness.state.requests.length); return sign(hash); },
  });
  witness = f.witness;
  let stepCount = 0;
  setH2AwaitHook((name) => { if (name === stepAwait) { stepCount++; return delay(1_100); } });
  const baseline = witness.state.requests.length;
  const first = await f.gateway.run('create_incident_ticket', relayTitle);
  assert.equal(first.reason, 'DELAYED', JSON.stringify(first));
  assert.equal(relayRows(f, 'RELAY_INTENT_RECORDED').length, 1);
  f.persist();
  const result = await f.gateway.run('create_incident_ticket', relayTitle);
  assert.equal(result.status, 'RESPONSE_RETAINED', JSON.stringify(result));
  assert.equal(stepCount, 2, 'exactly the real intent and result step ran');
  assert.equal(signedAt.length, 2);
  assert.ok(signedAt[0] > baseline, 'first expired view renewed before connector signing');
  assert.ok(signedAt[1] > signedAt[0], 'second expired view renewed before connector signing');
  assert.equal(relayRows(f, 'RELAY_RESULT_RECORDED').length, 1);
  assert.equal(f.countCalls(), 1);
});

test('AT-096 W2: unavailable renewal at a required real intent step writes no row and never sends', { timeout: 20_000 }, async (t) => {
  let signs = 0;
  const f = await configured(t, { label: 'intent-witness-down', witnessed: true, connectorSignHash(hash, sign) { signs++; return sign(hash); } });
  let reached = false;
  setH2AwaitHook(async (name) => {
    if (name === stepAwait && !reached) { reached = true; await delay(1_100); f.witness.down = true; }
  });
  const result = await f.gateway.run('create_incident_ticket', relayTitle);
  assert.equal(reached, true);
  // A final required-witness query may retain base's OUTCOME_UNKNOWN. The
  // exact witness refusal and known pre-write evidence remain mandatory.
  assert.ok(['NOT_DISPATCHED', 'OUTCOME_UNKNOWN'].includes(result.status), JSON.stringify(result));
  assert.equal(result.reason, 'WITNESS_UNAVAILABLE', JSON.stringify(result));
  assert.equal(result.detail.reason, 'UNREACHABLE');
  assertKnownPrewrite(result, 'INTENT');
  assert.equal(signs, 0);
  assert.equal(relayRows(f, 'RELAY_INTENT_RECORDED').length, 0);
  assert.equal(existsSync(f.paths().attempt), false);
  assert.equal(f.countCalls(), 0);
});

test('AT-096 W3: a split view at the actual ANCHORED step cannot dispatch or hide a committed row', { timeout: 20_000 }, async (t) => {
  const f = await configured(t, { label: 'anchored-split-view', witnessed: true, expectedStickySplitViewClose: true });
  assert.equal((await f.gateway.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
  f.persist();
  let reached = false;
  setH2AwaitHook(async (name) => {
    if (name === stepAwait && !reached) { reached = true; f.witness.splitView(); await delay(1_100); }
  });
  const result = await f.gateway.run('create_incident_ticket', relayTitle);
  assert.equal(reached, true);
  assert.ok(['NOT_DISPATCHED', 'OUTCOME_UNKNOWN'].includes(result.status), JSON.stringify(result));
  const anchored = relayRows(f, 'RELAY_RESULT_RECORDED');
  if (anchored.length === 1) {
    assert.ok(result.reason === 'COMMITTED_WITH_FINDING' || result.status === 'OUTCOME_UNKNOWN' && result.reason === 'WITNESS_SPLIT_VIEW');
    assert.equal(result.relayWrite.kind, 'ANCHORED');
    assert.equal(result.relayWrite.written, true);
    assert.equal(result.relayWrite.eventId, anchored[0].id);
    if (result.status === 'OUTCOME_UNKNOWN') assert.equal(result.externalOutcome, 'NOT_PROVEN');
  } else {
    assert.equal(anchored.length, 0);
    assert.equal(result.reason, 'WITNESS_SPLIT_VIEW', 'retain the exact Core split-view refusal');
    assertKnownPrewrite(result, 'ANCHORED');
  }
  assert.equal(existsSync(f.paths().attempt), false);
  assert.equal(f.countCalls(), 0);
});

test('AT-096 W4: witness failure at V1 retains ANCHORED and a later healthy run sends once', { timeout: 20_000 }, async (t) => {
  const f = await configured(t, { label: 'v1-witness-down', witnessed: true });
  assert.equal((await f.gateway.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
  f.persist();
  let reached = false;
  setH2AwaitHook(async (name) => {
    if (name === invokeAwait && !reached) { reached = true; await delay(1_100); f.witness.down = true; }
  });
  const refused = await f.gateway.run('create_incident_ticket', relayTitle);
  assert.equal(reached, true);
  assert.ok(['NOT_DISPATCHED', 'OUTCOME_UNKNOWN'].includes(refused.status), JSON.stringify(refused));
  assert.match(refused.reason, /^WITNESS_/);
  assert.equal(relayRows(f, 'RELAY_RESULT_RECORDED').length, 1);
  assert.equal(f.countCalls(), 0);
  setH2AwaitHook(undefined); f.witness.down = false;
  const retry = await f.gateway.run('create_incident_ticket', relayTitle);
  assert.equal(retry.status, 'RESPONSE_RETAINED', JSON.stringify(retry));
  assert.equal(relayRows(f, 'RELAY_INTENT_RECORDED').length, 1);
  assert.equal(relayRows(f, 'RELAY_RESULT_RECORDED').length, 1);
  assert.equal(f.countCalls(), 1);
});

test('AT-096 R1: actor revocation during R3 prevents a later report from writing ANCHORED or sending', async (t) => {
  const f = await configured(t, { label: 'revoked-in-wait' });
  let changed = false;
  setH2AwaitHook(async (name) => {
    if (name === 'gateway/await-018' && !changed) {
      changed = true;
      await f.owner.revoke('write');
      f.persist();
    }
  });
  const result = await f.gateway.run('create_incident_ticket', relayTitle);
  assert.equal(changed, true, JSON.stringify(h2Trace.slice(-24)));
  assert.notEqual(result.status, 'RESPONSE_RETAINED');
  assert.equal(relayRows(f, 'RELAY_RESULT_RECORDED').length, 0);
  assert.equal(f.countCalls(), 0);
});

test('AT-096 R2: revocation after actual ANCHORED but before V1 prevents send', async (t) => {
  const f = await configured(t, { label: 'revoked-before-v1' });
  assert.equal((await f.gateway.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
  f.persist();
  let changed = false;
  setH2AwaitHook(async (name) => {
    if (name === invokeAwait && !changed) { changed = true; await f.owner.revoke('write'); }
  });
  const result = await f.gateway.run('create_incident_ticket', relayTitle);
  assert.equal(changed, true);
  assert.notEqual(result.status, 'RESPONSE_RETAINED');
  assert.equal(relayRows(f, 'RELAY_RESULT_RECORDED').length, 1);
  assert.equal(existsSync(f.paths().attempt), false);
  assert.equal(f.countCalls(), 0);
});

test('AT-096 R3 plus required real-step timing: connector fenced after hook entry but before step signs nothing', async (t) => {
  let signs = 0;
  const f = await configured(t, { label: 'connector-before-step', connectorSignHash(hash, sign) { signs++; return sign(hash); } });
  let changed = false;
  setH2AwaitHook(async (name) => {
    if (name === 'gateway/relay-await-001' && !changed) { changed = true; await f.owner.advanceEpoch({ agent: f.connector.agent, from: 1, to: 2 }); }
  });
  const result = await f.gateway.run('create_incident_ticket', relayTitle);
  assert.equal(changed, true);
  assert.equal(result.status, 'NOT_DISPATCHED', JSON.stringify(result));
  assert.equal(signs, 0);
  assert.equal(relayRows(f, 'RELAY_INTENT_RECORDED').length, 0);
  assert.equal(f.countCalls(), 0);
});

test('required real-row SIGN timing: connector-epoch changes while connector signs; stale intent never appends', { timeout: 15_000 }, async (t) => {
  const entered = Promise.withResolvers(), release = Promise.withResolvers();
  let signs = 0;
  const f = await configured(t, {
    label: 'parked-connector-epoch',
    async connectorSignHash(hash, sign) { signs++; entered.resolve(); await release.promise; return sign(hash); },
  });
  const pending = f.gateway.run('create_incident_ticket', relayTitle);
  try {
    await entered.promise;
    await f.owner.advanceEpoch({ agent: f.connector.agent, from: 1, to: 2 });
    const afterOwner = f.historyBytes();
    release.resolve();
    const result = await pending;
    assert.equal(result.status, 'NOT_DISPATCHED', JSON.stringify(result));
    assert.equal(signs, 1, 'a stale session must not acquire a fresh retry signature');
    assert.equal(relayRows(f, 'RELAY_INTENT_RECORDED').length, 0);
    assert.deepEqual(f.historyBytes(), afterOwner);
    assert.equal(existsSync(f.paths().attempt), false); assert.equal(f.countCalls(), 0);
  } finally { release.resolve(); }
});

// r4 SPEC §6.8:529 and AT-040:315–320 require MOVED -> reread ->
// retry. The rejected first Core step appends nothing; the complete Gateway
// invocation may then append a fresh intent at the foreign head.
test('AT-040: one unrelated head move during Gateway SIGN discards the stale attempt and retries a fresh intent', { timeout: 15_000 }, async (t) => {
  const entered = Promise.withResolvers(), release = Promise.withResolvers(), signedHashes = [];
  const f = await configured(t, {
    label: 'parked-unrelated-head',
    async connectorSignHash(hash, sign) {
      signedHashes.push(hash);
      if (signedHashes.length === 1) { entered.resolve(); await release.promise; }
      return sign(hash);
    },
  });
  const pending = f.gateway.run('create_incident_ticket', relayTitle);
  try {
    await entered.promise;
    const staleHead = f.state().head;
    await f.owner.createRole({ id: 'unrelated-owner-head-change' });
    const foreignHead = f.state().head;
    release.resolve();
    const result = await pending;
    assert.equal(result.status, 'NOT_DISPATCHED', JSON.stringify(result));
    assert.equal(result.reason, 'DELAYED');
    assert.equal(signedHashes.length, 2, 'one discarded signature and one fresh retry signature');
    const rows = relayRows(f, 'RELAY_INTENT_RECORDED');
    assert.equal(rows.length, 1);
    assert.equal(rows[0].data.expectedHistoryHead.hash, foreignHead.hash);
    assert.equal(rows[0].data.expectedHistoryHead.position, foreignHead.position);
    assert.notEqual(rows[0].data.expectedHistoryHead.hash, staleHead.hash);
    assert.equal(rows[0].data.relayAuthorization.hash, signedHashes[1]);
    assert.notEqual(rows[0].data.relayAuthorization.hash, signedHashes[0]);
    assert.equal(existsSync(f.paths().attempt), false); assert.equal(f.countCalls(), 0);
  } finally { release.resolve(); }
});
