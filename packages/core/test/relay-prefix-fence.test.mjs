// AT116(f): actual signed relay writes must not retry onto an accepted fork.
// Fixtures and supported owner acceptance are read-only dependencies.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { createRelayFixture, deferred } from './support/relay-fixture.mjs';
import { openRelayOperator, classifyRelayWrite } from '../dist/adapter.js';
import { loadOwnerKeyFile, openHistoryStore, ownerKeyPathFor, signControlEvent } from '../dist/index.js';
import { EngineError } from '../dist/errors.js';
import { openHistoryStore as openInternalHistoryStore } from '../dist/store.js';
import { STORE_CUT } from './support/seams-live.mjs';

const bytes = f => readFileSync(f.local.historyFile);
const capture = promise => promise.then(value => ({ value }), error => ({ error }));
const input = intentId => ({ intentId, kind: 'HELD', commandId: 'k3', reason: 'operator' });
const commands = f => f.state().events.filter(e => e.type === 'RELAY_COMPENSATION_RECORDED');
async function prepared(t, label) {
  const handles = new Set();
  t.after(async () => { for (const handle of handles) await handle.close(); });
  const f = await createRelayFixture(t), pending = await f.seedPending(label), intentId = pending.intentId;
  const open = async (signHash = f.operatorSigner.signHash, extra = {}) => {
    const handle = await openRelayOperator({ ...f.local, ...f.operatorSigner, signHash, ...extra, storageBinding: f.storageBinding }, { dispatchNotStarted: () => true });
    handles.add(handle); return handle;
  };
  const ordinary = await open(), beforeHold = bytes(f);
  await ordinary.record({ intentId, kind: 'HELD', commandId: 'k1', reason: 'operator' });
  const beforeRelease = bytes(f);
  await ordinary.record({ intentId, kind: 'RELEASED', commandId: 'k2', reason: 'operator' });
  await ordinary.close(); handles.delete(ordinary);
  const signedHead = Object.freeze({ ...f.state().head });
  const accept = prefix => {
    writeFileSync(f.local.historyFile, prefix);
    const accepted = openHistoryStore(f.local.historyFile, { acceptRollback: true, witness: false,
      signer: loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile)) });
    try { assert.ok(accepted.verify().rollbackAcceptedAt !== undefined); }
    finally { accepted.close(); }
    assert.deepEqual(bytes(f), prefix, 'owner acceptance does not append a signed row');
  };
  return { ...f, intentId, open, beforeHold, beforeRelease, signedHead, accept };
}
async function parked(f) {
  const entered = deferred(), release = deferred(), hashes = [];
  const handle = await f.open(async hash => {
    hashes.push(hash);
    if (hashes.length === 1) { entered.resolve(); await release.promise; }
    return f.operatorSigner.signHash(hash);
  });
  const running = capture(handle.record(input(f.intentId)));
  await Promise.race([entered.promise, running.then(r => assert.fail(`write settled before SIGN: ${JSON.stringify(r)}`))]);
  return { handle, release, hashes, running };
}

for (const cut of ['before-hold', 'before-release', 'same-position-fork', 'longer-fork']) {
  test(`AT116(f) relay prefix fence: ${cut} is nonretryable after SIGN`, async t => {
    const f = await prepared(t, cut), blocked = await parked(f);
    t.after(() => blocked.release.resolve());
    try {
      f.accept(cut === 'before-release' ? f.beforeRelease : f.beforeHold);
      if (cut === 'same-position-fork' || cut === 'longer-fork') {
        await f.owner.createRole({ id: `fork-one:${cut}` });
        await f.owner.createRole({ id: `fork-two:${cut}` });
        if (cut === 'longer-fork') await f.owner.createRole({ id: `fork-three:${cut}` });
      }
      const accepted = bytes(f), state = f.state();
      if (cut === 'same-position-fork') assert.equal(state.head.position, f.signedHead.position);
      if (cut === 'longer-fork') assert.ok(state.head.position > f.signedHead.position);
      assert.notEqual(state.eventHistoryHashes[f.signedHead.position], f.signedHead.hash, 'the captured prefix is absent or replaced');
      blocked.release.resolve(); const stopped = await blocked.running;
      assert.equal(stopped.value, undefined);
      assert.equal(stopped.error.code, 'ROLLBACK_DETECTED'); assert.equal(stopped.error.mayHaveCommitted, false);
      assert.equal(stopped.error.detail.reason, 'SIGNED_PREFIX_CHANGED');
      assert.deepEqual(classifyRelayWrite(stopped.error), { kind: 'REFUSED', code: 'ROLLBACK_DETECTED' });
      assert.equal(blocked.hashes.length, 1, 'no stale invocation re-sign after accepted rollback');
      assert.deepEqual(bytes(f), accepted, 'the pending command cannot append to the accepted prefix');
      assert.equal(commands(f).some(e => e.data.commandId === 'k3'), false);

      // A new handle deliberately evaluates the command on the accepted history.
      let freshSigns = 0;
      const fresh = await f.open(hash => { freshSigns++; return f.operatorSigner.signHash(hash); });
      if (cut === 'before-release') {
        await assert.rejects(fresh.record(input(f.intentId)), e => e.code === 'TRANSITION_REJECTED' && e.detail?.reason === 'RELAY_HOLD');
        assert.equal(freshSigns, 0); assert.deepEqual(bytes(f), accepted);
      } else {
        const applied = await fresh.record(input(f.intentId)); assert.equal(applied.alreadyRecorded, false);
        assert.equal(freshSigns, 1); assert.equal(commands(f).filter(e => e.data.commandId === 'k3').length, 1);
      }
    } finally { blocked.release.resolve(); }
  });
}

test('relay prefix fence preserves append-only MOVED and one explicit fresh-sign retry', async t => {
  const f = await prepared(t, 'forward'), blocked = await parked(f);
  t.after(() => blocked.release.resolve());
  try {
    await f.owner.createRole({ id: 'ordinary-foreign-append' });
    const forward = bytes(f), state = f.state();
    assert.ok(state.head.position > f.signedHead.position);
    assert.equal(state.eventHistoryHashes[f.signedHead.position], f.signedHead.hash);
    blocked.release.resolve(); const moved = await blocked.running;
    assert.equal(moved.value, undefined); assert.equal(moved.error.code, 'HISTORY_CONFLICT');
    assert.deepEqual(classifyRelayWrite(moved.error), { kind: 'MOVED' });
    assert.equal(blocked.hashes.length, 1); assert.deepEqual(bytes(f), forward);
    const applied = await blocked.handle.record(input(f.intentId));
    assert.equal(applied.alreadyRecorded, false); assert.equal(blocked.hashes.length, 2);
    assert.notEqual(blocked.hashes[0], blocked.hashes[1], 'the forward retry signs its new head');
    assert.equal(commands(f).filter(e => e.data.commandId === 'k3').length, 1);
  } finally { blocked.release.resolve(); }
});

for (const point of ['before-append', 'line-appended']) {
  test(`relay prefix fence preserves real ${point} uncertainty without a new read`, async t => {
    const f = await prepared(t, `uncertainty-${point}`), probe = openInternalHistoryStore(f.local.historyFile, { inspect: true, witness: false });
    const prototype = Object.getPrototypeOf(probe), originalState = prototype.state, trackedHistory = probe.path; probe.close();
    let signs = 0, hit = false, afterCutReads = 0;
    const handle = await f.open(hash => { signs++; return f.operatorSigner.signHash(hash); });
    prototype.state = function (...args) {
      if (hit && this.path === trackedHistory) { afterCutReads++; throw new Error('unexpected query after uncertain append'); }
      return originalState.apply(this, args);
    };
    STORE_CUT.hook = cut => {
      if (cut !== point) return;
      delete STORE_CUT.hook; hit = true;
      throw Object.assign(new Error('SYNTHETIC_UNCERTAIN_APPEND'), { code: 'EIO' });
    };
    let failed;
    try { failed = await capture(handle.record(input(f.intentId))); }
    finally { delete STORE_CUT.hook; prototype.state = originalState; }
    assert.equal(hit, true); assert.equal(afterCutReads, 0); assert.equal(signs, 1);
    assert.equal(failed.value, undefined); assert.equal(failed.error.code, 'WRITE_UNCONFIRMED');
    assert.equal(failed.error.mayHaveCommitted, true);
    const outcome = classifyRelayWrite(failed.error);
    assert.equal(outcome.kind, 'UNKNOWN'); assert.equal(typeof outcome.eventId, 'string');
    assert.equal(outcome.eventId, failed.error.detail.eventId);
    const landed = commands(f).filter(e => e.data.commandId === 'k3');
    assert.equal(landed.length, point === 'line-appended' ? 1 : 0);
    if (landed.length === 1) assert.equal(landed[0].id, outcome.eventId);
  });
}

for (const busy of [false, true]) {
  test(`late append CAS ${busy ? 'busy refence is unavailable' : 'retains the original conflict object'}`, async t => {
    const f = await prepared(t, `late-cas-${busy}`), signer = loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile));
    const forward = await signControlEvent(signer, { id: 'owner:late-role', type: 'ROLE_CREATED', timestamp: f.signedHead.canonicalTime,
      data: { roleId: 'late-role', principalId: f.local.owner, exclusive: true } }, f.local.domain, f.signedHead, 'sha256');
    const probe = openInternalHistoryStore(f.local.historyFile, { inspect: true, witness: false }), prototype = Object.getPrototypeOf(probe);
    const originalState = prototype.state, originalExclusive = prototype.withExclusiveWriter, trackedHistory = probe.path; probe.close();
    let armed = false, changed = false, watch = false, stateReads = 0, injected = false, signs = 0, originalConflict, forwardBytes, clockStack;
    const clock = () => {
      if (armed && !changed) {
        armed = false; changed = true; clockStack = new Error('late clock').stack;
        const writer = openHistoryStore(f.local.historyFile, { witness: false, signer });
        try { writer.appendAtExpectedHead(forward, f.signedHead); } finally { writer.close(); }
        forwardBytes = bytes(f); watch = true;
      }
      return f.clock.now();
    };
    const handle = await f.open(async hash => { signs++; const signature = await f.operatorSigner.signHash(hash); armed = !changed; return signature; }, { now: clock });
    prototype.state = function (...args) {
      if (watch && this.path === trackedHistory && ++stateReads === 2 && busy) {
        injected = true; throw new EngineError('STORE_BUSY', 'synthetic busy prefix revalidation');
      }
      return originalState.apply(this, args);
    };
    prototype.withExclusiveWriter = function (...args) {
      try { return originalExclusive.apply(this, args); }
      catch (error) {
        if (watch && this.path === trackedHistory && originalConflict === undefined && error.code === 'HISTORY_CONFLICT') originalConflict = error;
        throw error;
      }
    };
    let failed;
    try { failed = await capture(handle.record(input(f.intentId))); }
    finally { watch = false; prototype.state = originalState; prototype.withExclusiveWriter = originalExclusive; }
    t.diagnostic(JSON.stringify({ busy, stateReads, injected, clockStack, error: { code: failed.error?.code, message: failed.error?.message, stack: failed.error?.stack?.split('\n').slice(0, 7) }, originalConflict: originalConflict?.code }));
    assert.equal(changed, true); assert.equal(signs, 1); assert.equal(failed.value, undefined);
    assert.equal(originalConflict?.code, 'HISTORY_CONFLICT'); assert.equal(originalConflict.mayHaveCommitted, false);
    assert.deepEqual(bytes(f), forwardBytes); assert.equal(commands(f).some(e => e.data.commandId === 'k3'), false);
    if (busy) {
      assert.equal(injected, true); assert.equal(stateReads, 2);
      assert.equal(failed.error.code, 'READ_UNAVAILABLE'); assert.equal(failed.error.mayHaveCommitted, false);
      assert.deepEqual(failed.error.detail, { reason: 'SIGNED_PREFIX_UNAVAILABLE', cause: 'HISTORY_CONFLICT' });
      assert.deepEqual(classifyRelayWrite(failed.error), { kind: 'REFUSED', code: 'READ_UNAVAILABLE' });
    } else {
      assert.equal(injected, false); assert.equal(failed.error, originalConflict);
      assert.deepEqual(classifyRelayWrite(failed.error), { kind: 'MOVED' });
    }
  });
}
