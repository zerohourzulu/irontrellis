// Post-fence CAS classification: accepted prefix loss is not a forward retry.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { createRelayFixture } from './support/relay-fixture.mjs';
import { openRelayOperator, openHistoryStore } from '../src/store.ts';
import { classifyRelayWrite } from '../src/outbox-relay.ts';
import { loadOwnerKeyFile, ownerKeyPathFor, signControlEvent } from '../src/signer.ts';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const capture = promise => promise.then(value => ({ value }), error => ({ error }));
const serializedError = error => error === undefined ? undefined : ({ name: error.name, message: error.message, code: error.code,
  mayHaveCommitted: error.mayHaveCommitted, ownKeys: Object.keys(error), detailState: error.detail === undefined ? 'undefined' : error.detail === null ? 'null' : 'present',
  ...(error.detail === undefined ? {} : { detail: error.detail }), classification: classifyRelayWrite(error) });
function save(name, value, raw = false) {
  const directory = process.env.IRONTRELLIS_RELAY_PREFIX_CAS_EVIDENCE_DIR; if (directory === undefined) return;
  mkdirSync(directory, { recursive: true }); writeFileSync(join(directory, name), raw ? value : JSON.stringify(value, null, 2) + '\n');
}

for (const mode of ['accepted-cut', 'append-only']) test(`relay prefix CAS: ${mode} after post-sign fence has the right retry classification`, async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending(`post-fence:${mode}`), intentId = seeded.intentId;
  const handles = []; t.after(async () => { for (const handle of handles) await handle.close(); });
  const options = { ...f.local, ...f.operatorSigner, storageBinding: f.storageBinding }, host = { dispatchNotStarted: () => true };
  const ordinary = await openRelayOperator(options, host); handles.push(ordinary);
  const beforeHold = f.historyBytes(); await ordinary.record({ intentId, kind: 'HELD', commandId: 'k1', reason: 'operator' });
  await ordinary.record({ intentId, kind: 'RELEASED', commandId: 'k2', reason: 'operator' }); await ordinary.close();
  const signedHead = { ...f.state().head }, original = f.historyBytes(), signer = loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile));
  const forward = mode === 'append-only' ? await signControlEvent(signer, { id: 'ordinary:post-fence-role', type: 'ROLE_CREATED', timestamp: signedHead.canonicalTime,
    data: { roleId: 'post-fence-role', principalId: f.local.owner, exclusive: true } }, f.local.domain, signedHead, 'sha256') : undefined;
  let armed = false, triggered = false, signs = 0, callbackStack, callbackError, changedBytes, prefixAtCallback;
  const clock = () => {
    if (armed && !triggered) {
      triggered = true; armed = false; callbackStack = new Error('post-sign clock callback').stack;
      prefixAtCallback = f.state().eventHistoryHashes[signedHead.position];
      try { if (mode === 'accepted-cut') {
        writeFileSync(f.local.historyFile, beforeHold);
        const accepted = openHistoryStore(f.local.historyFile, { acceptRollback: true, witness: false, signer });
        try { assert.ok(accepted.verify().rollbackAcceptedAt !== undefined); } finally { accepted.close(); }
      } else {
        const writer = openHistoryStore(f.local.historyFile, { witness: false, signer });
        try { writer.appendAtExpectedHead(forward, signedHead); } finally { writer.close(); }
      }
      changedBytes = f.historyBytes(); } catch (error) { callbackError = serializedError(error); changedBytes = f.historyBytes(); throw error; }
    }
    return f.clock.now();
  };
  const handle = await openRelayOperator({ ...options, now: clock,
    async signHash(challenge) { signs++; const signature = await f.operatorSigner.signHash(challenge); armed = !triggered; return signature; } }, host); handles.push(handle);
  const input = { intentId, kind: 'HELD', commandId: 'k3', reason: 'operator' };
  const first = await capture(handle.record(input)), signsAfterFirst = signs, afterFirst = f.historyBytes();
  assert.equal(triggered, true); assert.equal(prefixAtCallback, signedHead.hash, 'signed prefix was still present when the post-fence callback began');
  assert.ok(callbackStack.includes('session-writes.ts:'), callbackStack);
  const firstClassification = first.error === undefined ? undefined : classifyRelayWrite(first.error);
  // Preserve a substantive effect if the bug tells a caller to retry. On the
  // corrected path this branch is never taken for an accepted cut.
  let retried;
  if (firstClassification?.kind === 'MOVED') retried = await capture(handle.record(input));
  const finalBytes = f.historyBytes(), commands = f.events().filter(e => e.type === 'RELAY_COMPENSATION_RECORDED').map(e => ({ id: e.id, kind: e.data.kind, commandId: e.data.commandId, seq: e.data.seq }));
  const observations = { mode, intentId, signedHead, callbackStack, callbackError, prefixAtCallback, signsAfterFirst, signsFinal: signs,
    first: { ...(first.error === undefined ? { value: first.value } : { error: serializedError(first.error) }) },
    ...(retried === undefined ? {} : { retried: retried.error === undefined ? { value: retried.value } : { error: serializedError(retried.error) } }),
    originalBytes: original.length, originalSha256: hash(original), acceptedOrForwardBytes: changedBytes.length, acceptedOrForwardSha256: hash(changedBytes),
    afterFirstBytes: afterFirst.length, afterFirstSha256: hash(afterFirst), finalBytes: finalBytes.length, finalSha256: hash(finalBytes), commands };
  save(`${mode}-observations.json`, observations); save(`${mode}-after-change.jsonl`, changedBytes, true); save(`${mode}-after-first.jsonl`, afterFirst, true); save(`${mode}-final.jsonl`, finalBytes, true);
  t.diagnostic(JSON.stringify({ mode, callbackError, first: serializedError(first.error), signsAfterFirst, signsFinal: signs, retriedRecorded: retried?.value?.alreadyRecorded === false, commandKinds: commands.map(r => `${r.kind}:${r.commandId}`), afterFirstUnchanged: afterFirst.equals(changedBytes) }));
  assert.equal(first.value, undefined); assert.equal(signsAfterFirst, 1); assert.deepEqual(afterFirst, changedBytes);
  if (mode === 'accepted-cut') {
    assert.equal(first.error?.code, 'ROLLBACK_DETECTED'); assert.equal(first.error.mayHaveCommitted, false);
    assert.deepEqual(firstClassification, { kind: 'REFUSED', code: 'ROLLBACK_DETECTED' });
    assert.equal(signs, 1); assert.deepEqual(finalBytes, changedBytes); assert.equal(commands.some(e => e.commandId === 'k3'), false);
  } else {
    assert.equal(first.error?.code, 'HISTORY_CONFLICT'); assert.deepEqual(firstClassification, { kind: 'MOVED' });
    assert.equal(retried?.value?.alreadyRecorded, false); assert.equal(signs, 2); assert.equal(commands.filter(e => e.commandId === 'k3').length, 1);
  }
});
