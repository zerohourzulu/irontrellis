// The adapter compares the wire answer. Check the exact T3 reason and position here too.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { replay } from '../../packages/core/dist/index.js';
import { validateAdministrativeTransition } from '../../packages/core/dist/authority.js';
import { ownerTimeOf } from '../../packages/core/dist/session-time.js';

const bytes = readFileSync(new URL('vectors.json', import.meta.url));
const vectors = JSON.parse(bytes);
const manifest = JSON.parse(readFileSync(new URL('MANIFEST.json', import.meta.url)));
assert.equal(manifest.challengeProfile, 'g3');
assert.equal(manifest.engineDerived, true);
assert.equal(manifest.vectorsSha256, createHash('sha256').update(bytes).digest('hex'));
assert.equal(vectors.length, 3);
assert.equal(manifest.suite, 'v2-admin-horizon');
assert.deepEqual(manifest.counts, { replay: 3, total: 3 });
assert.deepEqual(manifest.vectors, vectors.map((v) => ({
  id: v.id, kind: v.kind, topic: v.topic, purpose: v.purpose,
  sha256: createHash('sha256').update(JSON.stringify(v)).digest('hex'),
})));
const [at, late, wider] = vectors;
assert.deepEqual(late.events.slice(0, -1), at.events.slice(0, -1));
assert.deepEqual(late.events.at(-1).id, at.events.at(-1).id);
const fields = ({ administrativeAuthorization, ...data }) => data;
assert.deepEqual(fields(late.events.at(-1).data), fields(at.events.at(-1).data));
// The wider horizon changes genesis, hence history-derived consumption and receipt
// identifiers. Check each link against its own prefix before comparing the payloads.
function obligation(vector) {
  const [consumption, receipt, last] = vector.events.slice(-3);
  const { record, ...data } = fields(last.data);
  const { trigger, causalReceiptContentHash, ...terms } = record;
  assert.equal(consumption.type, 'TRANSACTION_INTENT_CONSUMED');
  assert.equal(receipt.type, 'RECEIPT_RECORDED');
  assert.equal(trigger, consumption.id);
  assert.equal(causalReceiptContentHash, receipt.data.receiptContentHash);
  assert.equal(terms.sourceIntentId, consumption.data.intentId);
  assert.equal(terms.sourceIntentId, receipt.data.intentId);
  return { ...data, record: terms };
}
assert.deepEqual(obligation(wider), obligation(at));
assert.deepEqual(obligation(late), obligation(at));
for (const [vector, horizon, time, suffix] of [
  [at, 3, 103, 'accepts-administrative-at-the-bound'],
  [late, 3, 104, 'rejects-administrative-past-the-bound'],
  [wider, 4, 104, 'accepts-administrative-at-the-wider-bound'],
]) {
  assert.equal(vector.id, 'replay/v2r/session-time-horizon/' + suffix);
  assert.equal(vector.kind, 'replay');
  const event = vector.events.at(-1);
  const position = vector.events.length - 1;
  const before = replay(vector.events.slice(0, -1));
  assert.equal(before.status, 'ACCEPTED');
  assert.equal(ownerTimeOf(before.state), 100);
  assert.equal(before.state.genesis.sessionTimeHorizonMs, horizon);
  assert.equal(before.head.canonicalTime, 103);
  assert.equal(event.type, 'OBLIGATION_CREATED');
  assert.equal(event.timestamp, time);
  assert.equal(event.data.administrativeAuthorization.challenge.evaluationTime, time);
  const auth = validateAdministrativeTransition(before.state, event, position);
  assert.equal(auth.ok, true, auth.reason);
  const result = replay(vector.events);
  if (time > 100 + horizon) {
    assert.deepEqual([result.status, result.position, result.code, result.reason],
      ['REJECTED', position, 'TRANSITION_INVALID', 'time: a session-signed event may not pass the session time horizon']);
    assert.deepEqual(vector.rejection, { code: result.code, position });
    assert.deepEqual(vector.expect, { status: 'REJECTED', head: null, code: result.code, stateRoot: null, projectionHead: null });
  } else {
    assert.equal(result.status, 'ACCEPTED');
    assert.equal(result.head.position, position);
    assert.equal(typeof result.stateRoot, 'string');
    assert.deepEqual(vector.expect, JSON.parse(JSON.stringify({
      status: 'ACCEPTED', head: result.head, code: null, stateRoot: result.stateRoot, projectionHead: result.projectionHead ?? null
    })));
    assert.equal(Object.hasOwn(vector, 'rejection'), false);
  }
  console.log(suffix, 'position', position, 'authority valid', result.status, result.code ?? 'OK');
}
