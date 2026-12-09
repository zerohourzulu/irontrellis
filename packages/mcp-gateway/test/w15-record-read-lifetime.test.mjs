// Actual enclosing Gateway operations only. These LIVE cases do not claim a
// reachable pair of different packed tuples, a reset-budget kill, or witnesses.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { h2Trace, setH2AwaitHook } from '../../core/test/support/seams-live.mjs';
import { relayStorageFixture, relayTitle } from './support/relay-storage-fixture.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const errorData = error => ({ name: error?.name, code: error?.code, message: error?.message, stack: error?.stack });
const rowsFor = (state, operationId) => state.events.filter(event => event.type.startsWith('RELAY_') && event.data.intentId === operationId);

async function actualCase(t, label, body) {
  const f = await relayStorageFixture(t, { label: `w15-lifetime-${label}` });
  const out = process.env.W15_LIFETIME_EVIDENCE === undefined ? join(f.directory, 'w15-lifetime-evidence')
    : join(process.env.W15_LIFETIME_EVIDENCE, label);
  mkdirSync(out, { recursive: true, mode: 0o700 });
  const proof = { label, mechanism: 'Actual Gateway, real admitted history, actual connector signatures and offline anchor report fixture.',
    limits: 'LIVE lifetime components only; no configured witness, genuine two-discovery behavior, reset-budget kill, VM or whole-AT qualification.', snapshots: [] };
  const opened = [];
  const open = async options => { const gateway = await f.open(options); opened.push(gateway); return gateway; };
  const snapshot = name => {
    const state = f.state(), H = f.historyBytes();
    writeFileSync(join(out, `${name}.history.jsonl`), H);
    const provider = join(f.directory, 'case', 'tickets.calls.jsonl');
    writeFileSync(join(out, `${name}.provider.jsonl`), existsSync(provider) ? readFileSync(provider) : Buffer.alloc(0));
    const value = { name, historySHA256: sha(H), historyBytes: H.length, head: state.head,
      admissionEventId: state.intentAdmissions.get(f.operationId)?.admissionEventId,
      relay: state.relays.get(f.operationId), relayRows: rowsFor(state, f.operationId),
      attemptPresent: existsSync(f.paths().attempt), consumption: state.intentConsumptions.get(f.operationId), providerCalls: f.countCalls() };
    proof.snapshots.push(value); return value;
  };
  const traceStart = h2Trace.length;
  let failure;
  try { await body({ f, proof, open, snapshot }); }
  catch (error) { failure = error; proof.failure = errorData(error); }
  finally {
    setH2AwaitHook(undefined);
    for (const gateway of opened.reverse()) {
      try { await gateway.close(); }
      catch (error) { (proof.closeFailures ??= []).push(errorData(error)); failure ??= error; }
    }
    proof.trace = h2Trace.slice(traceStart);
    try { writeFileSync(join(out, 'PROOF-01.json'), JSON.stringify(proof, null, 2) + '\n'); }
    catch (error) { failure ??= error; t.diagnostic(`W15 proof publication failed: ${error.message}`); }
    t.diagnostic(`W15_LIFETIME ${JSON.stringify({ label, evidence: out, snapshots: proof.snapshots.length, failed: failure !== undefined })}`);
  }
  if (failure !== undefined) throw failure;
}

test('W15 lifetime: real INTENT and ANCHORED SIGN movement replaces stale candidates within actual begin/afterWait operations', { timeout: 30_000 }, async t => {
  await actualCase(t, 'sign-movement', async ({ f, proof, open, snapshot }) => {
    await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'w15-lifetime' });
    let phase = 'registration', armed = true;
    proof.signs = []; proof.movements = []; proof.awaitNames = [];
    setH2AwaitHook(name => { proof.awaitNames.push(name); });
    const gateway = await open({ relay: { expiresAfterMs: 60_000 }, connectorSigner: {
      session: f.connectorSigner.session,
      async signHash(hash) {
        const before = snapshot(`sign-${proof.signs.length + 1}-before`);
        proof.signs.push({ phase, hash, head: before.head });
        if (armed) {
          armed = false;
          const written = await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: `w15-${phase}-movement` });
          const after = snapshot(`sign-${proof.signs.length}-after-control`);
          proof.movements.push({ phase, eventId: written.eventId, before, after });
        }
        return f.connectorSigner.signHash(hash);
      },
    } });
    const first = await gateway.run('create_incident_ticket', relayTitle);
    proof.registration = first;
    assert.equal(first.reason, 'DELAYED', JSON.stringify(first));
    const registered = snapshot('registered');
    const admission = registered.admissionEventId;
    assert.equal(typeof admission, 'string');
    assert.equal(registered.providerCalls, 0);
    assert.equal(registered.attemptPresent, false);
    assert.equal(registered.consumption, undefined);
    assert.equal(registered.relay.status, 'PENDING');
    assert.equal(registered.relayRows.length, 1);
    assert.equal(registered.relayRows[0].type, 'RELAY_INTENT_RECORDED');
    assert.equal(registered.relayRows[0].data.admissionEventId, admission);
    assert.equal(proof.signs.filter(row => row.phase === 'registration').length, 2, 'the first real signature moved; one fresh candidate signed');

    f.persist();
    phase = 'anchoring'; armed = true;
    const second = await gateway.run('create_incident_ticket', relayTitle);
    proof.completed = second;
    assert.equal(second.status, 'RESPONSE_RETAINED', JSON.stringify(second));
    assert.equal(second.dispatchPerformed, true);
    const completed = snapshot('completed');
    assert.equal(completed.admissionEventId, admission, 'neither movement admits another operation');
    assert.equal(completed.relay.status, 'ANCHORED');
    assert.equal(completed.providerCalls, 1);
    assert.equal(completed.attemptPresent, true);
    assert.ok(completed.consumption, 'the actual send has its real consumption');
    assert.deepEqual(completed.relayRows.map(row => row.type), ['RELAY_INTENT_RECORDED', 'RELAY_RESULT_RECORDED']);
    assert.equal(proof.signs.filter(row => row.phase === 'anchoring').length, 2, 'ANCHORED also replaces its stale signature exactly once');
    assert.equal(proof.movements.length, 2);
    const state = f.state();
    for (const [index, moved] of proof.movements.entries()) {
      const candidates = proof.signs.filter(row => row.phase === moved.phase);
      const durable = completed.relayRows[index];
      assert.notEqual(moved.after.historySHA256, moved.before.historySHA256);
      assert.equal(moved.after.head.position, moved.before.head.position + 1, 'one actual owner control advanced the prefix during SIGN');
      assert.ok(state.events.some(event => event.id === moved.eventId));
      assert.notEqual(candidates[0].hash, candidates[1].hash, 'expected-head challenge changed');
      assert.deepEqual(durable.data.expectedHistoryHead, moved.after.head, 'durable row follows the new actual prefix');
      assert.notDeepEqual(durable.data.expectedHistoryHead, moved.before.head, 'stale signed prefix was never appended');
      assert.equal(durable.data.relayAuthorization.hash, candidates[1].hash, 'durable row uses the fresh signature challenge');
      assert.notEqual(durable.data.relayAuthorization.hash, candidates[0].hash);
    }
    const resultPosition = state.events.findIndex(event => event.id === completed.relayRows[1].id);
    assert.ok(completed.consumption.eventPosition > resultPosition, 'consumption follows the sole ANCHORED row');
    assert.ok(proof.awaitNames.includes('gateway/relay-await-001'));
    assert.ok(proof.awaitNames.includes('gateway/await-018'));
    assert.ok(proof.awaitNames.includes('gateway/relay-await-003'));
  });
});

for (const phase of ['own-sweep-before-begin', 'after-wait']) {
  test(`W15 lifetime: actual ${phase} expiry keeps one admission and records one EXPIRED without dispatch`, { timeout: 30_000 }, async t => {
    await actualCase(t, phase, async ({ f, proof, open, snapshot }) => {
      await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'w15-lifetime-expiry' });
      let clock = Math.max(Date.now(), f.state().head.canonicalTime), signs = 0;
      const gateway = await open({ local: { ...f.local, now: () => clock }, relay: { expiresAfterMs: 1000 },
        connectorSigner: { session: f.connectorSigner.session, signHash(hash) { signs++; return f.connectorSigner.signHash(hash); } } });
      const first = await gateway.run('create_incident_ticket', relayTitle);
      proof.registration = first;
      assert.equal(first.reason, 'DELAYED', JSON.stringify(first));
      const before = snapshot('registered'), signsBefore = signs;
      assert.equal(before.relay.status, 'PENDING');
      assert.equal(before.relayRows.length, 1);
      assert.equal(before.providerCalls, 0);
      proof.awaitNames = [];
      let clockChanged = false;
      if (phase === 'own-sweep-before-begin') {
        clock = before.relay.expiresAt + 1;
        proof.clockBoundary = { old: before, afterClock: snapshot('clock-advanced'), now: clock };
        clockChanged = true;
      }
      setH2AwaitHook(name => {
        proof.awaitNames.push(name);
        if (phase === 'after-wait' && name === 'gateway/await-018' && !clockChanged) {
          clockChanged = true;
          const old = snapshot('at-wait-entry');
          clock = before.relay.expiresAt + 1;
          proof.clockBoundary = { old, afterClock: snapshot('at-wait-clock-advanced'), now: clock };
        }
      });
      const result = await gateway.run('create_incident_ticket', relayTitle);
      proof.actual = result;
      const after = snapshot('expired');
      proof.signsBefore = signsBefore; proof.signsAfter = signs;
      assert.equal(clockChanged, true, 'the named actual phase was reached');
      assert.equal(proof.clockBoundary.afterClock.historySHA256, proof.clockBoundary.old.historySHA256, 'clock change alone did not alter H');
      assert.deepEqual(proof.clockBoundary.afterClock.head, proof.clockBoundary.old.head);
      assert.equal(result.status, 'NOT_DISPATCHED', JSON.stringify(result));
      assert.equal(result.reason, 'ANCHOR_EXPIRED', JSON.stringify(result));
      assert.equal(result.dispatchPerformed, false);
      assert.equal(after.admissionEventId, before.admissionEventId);
      assert.equal(after.relay.status, 'EXPIRED');
      assert.deepEqual(after.relayRows.map(row => row.data.kind ?? row.type), ['RELAY_INTENT_RECORDED', 'EXPIRED']);
      assert.equal(signs - signsBefore, 1, 'only the actual EXPIRED step signs after registration');
      assert.equal(after.providerCalls, 0);
      assert.equal(after.attemptPresent, false);
      assert.equal(after.consumption, undefined);
      assert.ok(proof.awaitNames.includes('gateway/relay-await-002'), 'actual expiration write path ran');
      const wait = proof.awaitNames.indexOf('gateway/await-018'), expiry = proof.awaitNames.indexOf('gateway/relay-await-002');
      if (phase === 'after-wait') assert.ok(wait >= 0 && expiry > wait, 'begin passed; expiry was selected after the real wait');
      else assert.equal(wait, -1, 'own-intent sweep closed the operation before waiting');
    });
  });
}
