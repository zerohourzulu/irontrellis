// Actual Core producer controls, using the same source graph as the existing
// real relay-fixture. These are Core hosts, not Gateway filesystem predicates.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRelayFixture, deferred, hooksWith } from './support/relay-fixture.mjs';
import { openRelayOperator } from '../src/store.ts';
import { replay } from '../src/index.ts';
import { canonicalEncode } from '../src/canonical.ts';
import { storageGenerationView } from '../src/state.ts';

const data = value => JSON.parse(JSON.stringify(value));
const selectorFor = operationId => ({ operationId, packedItem: null });
const invalid = error => error?.code === 'INVALID_INPUT' && error.mayHaveCommitted === false;
const unavailable = error => error?.code === 'TRANSITION_REJECTED' && error.mayHaveCommitted === false
  && error.detail?.reason === 'HOST_PRECONDITION_REFUSED' && error.detail?.hostCode === 'STORAGE_UNAVAILABLE';
const command = (intentId, id, extra = {}) => ({ intentId, commandId: `command:${id}`, kind: 'HELD', reason: 'record-read-control', ...extra });
function frozenTree(value) {
  if (value === null || typeof value !== 'object') return;
  assert.equal(Object.isFrozen(value), true);
  for (const child of Object.values(value)) frozenTree(child);
}
function checkEnvelope(intentId, facts, state, binding, selector = selectorFor(intentId)) {
  assert.deepEqual(Object.keys(facts).sort(), ['recordRead', 'storage', 'termsCommitment']);
  assert.equal(facts.recordRead.scope, 'LOCKED_RELAY_CURRENT');
  assert.deepEqual(data(facts.recordRead.selector), selector);
  const op = facts.recordRead.operation;
  assert.equal(op.intentId, intentId); assert.equal(op.historyId, state.eventHistoryHashes[0]);
  assert.deepEqual(data(op.head), data(state.head));
  assert.deepEqual(data(facts.storage), data(storageGenerationView(state, binding)));
  assert.deepEqual(data(op.storageGeneration), data(facts.storage));
  assert.notEqual(op.storageGeneration, facts.storage, 'whole capture copies each DAG occurrence');
  assert.equal(op.storageAdmissions, state.intentAdmissions.size);
  assert.equal(facts.termsCommitment, state.intentDeclarations.get(intentId)?.data.termsCommitment ?? null);
  assert.equal(Object.hasOwn(op, 'packedItemFacts'), false);
  for (const key of ['relay', 'outcome', 'admissionPrefixHash', 'recordedEffect', 'dispatchEvidence', 'anchorHashes', 'storagePublication']) assert.equal(Object.hasOwn(op, key), false, key);
  frozenTree(facts);
}
async function operator(t, f, host, { binding = f.storageBinding, signHash } = {}) {
  let signs = 0;
  const handle = await openRelayOperator({ ...f.local, storageBinding: binding, session: f.operatorSigner.session,
    signHash(hash) { signs++; return signHash === undefined ? f.operatorSigner.signHash(hash) : signHash(hash, f.operatorSigner.signHash); } },
  { dispatchNotStarted: host });
  t.after(() => handle.close());
  return { handle, signs: () => signs };
}
async function enteredBeforeCompletion(entered, pending) {
  await Promise.race([entered.promise, pending.then(() => { throw new Error('writer completed before SIGN gate'); }, error => { throw error; })]);
}
function stateBefore(f, eventId) {
  const events = f.events(), index = events.findIndex(event => event.id === eventId);
  assert.ok(index > 0);
  const accepted = replay(events.slice(0, index));
  assert.equal(accepted.status, 'ACCEPTED', JSON.stringify(accepted));
  return accepted.state;
}

// Independent whole-envelope oracle assembled from a completed General query;
// no returned host answer supplies expected IDs, fields or encoded byte count.
function expectedEnvelope(full, selector) {
  const a = full.admission;
  const op = { intentId: full.intentId, historyId: full.historyId, head: full.head,
    admission: { admissionEventId: a.admissionEventId, admissionEventPosition: a.admissionEventPosition,
      admissionHead: a.admissionHead, adapterIdentity: { idempotencyKey: a.adapterIdentity.idempotencyKey,
        submissionFingerprint: a.adapterIdentity.submissionFingerprint } },
    declaration: { data: Object.hasOwn(full.declaration.data, 'termsCommitment') ? { termsCommitment: full.declaration.data.termsCommitment } : {} },
    storageGeneration: full.storageGeneration, storageAdmissions: full.storageAdmissions };
  return { storage: full.storageGeneration, termsCommitment: op.declaration.data.termsCommitment ?? null,
    recordRead: { scope: 'LOCKED_RELAY_CURRENT', selector, operation: op } };
}
function metrics(value, depth = 0) {
  let nodes = 1, deepest = depth;
  if (value !== null && typeof value === 'object') for (const child of Object.values(value)) {
    const m = metrics(child, depth + 1); nodes += m.nodes; deepest = Math.max(deepest, m.depth);
  }
  return { nodes, depth: deepest, bytes: Buffer.byteLength(canonicalEncode(value), 'utf8') };
}
async function pendingAtBinding(f, label, binding, expiresAt) {
  const op = f.operation(label), shared = await f.openShared({ storageBinding: binding }); let written;
  const answer = await shared.run(op, f.adapter(), hooksWith(async (_context, writer) => {
    written = await writer.recordRelayIntent(f.intentInput(op.intentId, { expiresAt }));
    return { status: 'NOT_DISPATCHED', reason: 'FIXTURE_PENDING' };
  }));
  assert.equal(answer.status, 'NOT_DISPATCHED', JSON.stringify(answer));
  assert.equal(typeof written.eventId, 'string');
  return { op, intentId: op.intentId, shared, written };
}
// Authenticated retired bindings, not patched state or a captureData surrogate.
// The duplicated-storage premeasure only picks a bounded near-limit history;
// the final size oracle below uses the real admission and completed General query.
async function nearByteLimit(t, label, over) {
  const f = await createRelayFixture(t), slot = 'é'.repeat(128);
  assert.equal(Buffer.byteLength(slot), 256);
  let binding, previous, retired = 0;
  for (let number = 1; number <= 63; number++) {
    const id = '0x' + number.toString(16).padStart(64, '0');
    await f.owner.advanceStorageGeneration({ slot, storageId: id, reason: 'record-read-boundary',
      ...(previous === undefined ? {} : { rebind: { previousStorageId: previous } }) });
    binding = { slot, id }; previous = id; retired = number - 1;
    const storage = storageGenerationView(f.state(), binding);
    const lower = metrics({ storage, recordRead: { operation: { storageGeneration: storage } } }).bytes;
    if (lower >= (over ? 65_537 : 62_000)) break;
  }
  const seeded = await pendingAtBinding(f, label, binding, f.clock.now() + 1000);
  const full = seeded.shared.operationFacts(seeded.intentId), expected = expectedEnvelope(full, selectorFor(seeded.intentId));
  const measured = metrics(expected);
  assert.equal(full.storageGeneration.retiredInSlot.length, retired);
  assert.ok(measured.nodes < 4096 && measured.depth <= 16, JSON.stringify(measured));
  assert.ok(metrics(expected.recordRead.operation).bytes < 65_536, 'inner compact data alone fits; whole envelope is the tested boundary');
  if (over) assert.ok(measured.bytes > 65_536 && measured.bytes <= 69_632, JSON.stringify(measured));
  else assert.ok(measured.bytes <= 65_536 && measured.bytes >= 61_440, JSON.stringify(measured));
  t.diagnostic(JSON.stringify({ phase: 'authenticated-envelope-before-SIGN', label, retired, ...measured, over }));
  return { f, binding, ...seeded, expected, measured };
}

test('RecordRead actual owned operator: public QUERY is ordinary data; locked callback gets complete same-head captured facts', async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending('host-operator'); const observed = [];
  let handle;
  const op = await operator(t, f, (id, facts) => {
    observed.push({ id, facts });
    assert.throws(() => handle.recordReadFacts(selectorFor(id)), error => error?.code === 'READ_UNAVAILABLE');
    return true;
  });
  handle = op.handle;
  const before = f.state(), query = handle.recordReadFacts(selectorFor(seeded.intentId));
  assert.equal(Object.hasOwn(query, 'scope'), false); assert.equal(Object.hasOwn(query, 'recordRead'), false);
  assert.equal(query.intentId, seeded.intentId); assert.equal(Object.hasOwn(query, 'packedItemFacts'), false);
  const result = await handle.record(command(seeded.intentId, 'operator'));
  assert.equal(op.signs(), 1); assert.equal(observed.length, 1);
  checkEnvelope(observed[0].id, observed[0].facts, before, f.storageBinding);
  assert.equal(f.rows(seeded.intentId).at(-1).event.id, result.eventId);
  assert.equal(f.state().relays.get(seeded.intentId).held, true);
});

test('RecordRead actual queued connector EXPIRED and run-step EXPIRED each receive the complete preappend state', async t => {
  const f = await createRelayFixture(t), queued = await f.seedOverdue('host-queued'), step = await f.seedOverdue('host-step');
  const seen = [], shared = await f.openShared({ relayDispatchNotStarted(id, facts) { seen.push({ id, facts }); return true; } });
  const queuedResult = await shared.recording().connector.recordRelayExpired({ intentId: queued.intentId });
  let stepResult;
  const answer = await shared.run(f.operation('host-step-owner'), f.adapter(), hooksWith(async (_context, writer) => {
    stepResult = await writer.recordRelayExpired({ intentId: step.intentId });
    return { status: 'NOT_DISPATCHED', reason: 'TARGETED_HOST_CONTROL' };
  }));
  assert.equal(answer.status, 'NOT_DISPATCHED', JSON.stringify(answer));
  assert.deepEqual(seen.map(item => item.id), [queued.intentId, step.intentId]);
  for (const [observation, result] of [[seen[0], queuedResult], [seen[1], stepResult]]) {
    checkEnvelope(observation.id, observation.facts, stateBefore(f, result.eventId), f.storageBinding);
    assert.equal(f.rows(observation.id).at(-1).event.data.kind, 'EXPIRED');
  }
});

test('RecordRead actual operator captures selector before native SIGN; caller mutation cannot change locked selection', { timeout: 15_000 }, async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending('host-selector'), entered = deferred(), release = deferred(), seen = [];
  const op = await operator(t, f, (id, facts) => { seen.push({ id, facts }); return true; },
    { async signHash(hash, sign) { entered.resolve(); await release.promise; return sign(hash); } });
  const supplied = selectorFor(seeded.intentId), before = f.state();
  const running = op.handle.record(command(seeded.intentId, 'selector'), supplied);
  try {
    await enteredBeforeCompletion(entered, running);
    supplied.operationId = 'intent:foreign-after-SIGN'; supplied.packedItem = { finalPosition: before.head.position };
  } finally { release.resolve(); }
  const result = await running;
  assert.equal(op.signs(), 1); assert.equal(seen.length, 1);
  checkEnvelope(seen[0].id, seen[0].facts, before, f.storageBinding);
  assert.equal(f.rows(seeded.intentId).at(-1).event.id, result.eventId);
});

test('RecordRead actual operator and connector selector rejection precedes SIGN, callback and append', async t => {
  const f = await createRelayFixture(t), seeded = await f.seedOverdue('host-invalid'); let calls = 0;
  const op = await operator(t, f, () => { calls++; return true; });
  const shared = await f.openShared({ relayDispatchNotStarted() { calls++; return true; } });
  const before = f.historyBytes(), connectorSigns = f.signs();
  for (const supplied of [{ operationId: 'intent:foreign', packedItem: null },
    { operationId: seeded.intentId, packedItem: { finalPosition: -1 } }]) {
    await assert.rejects(async () => op.handle.record(command(seeded.intentId, 'invalid'), supplied), invalid);
    await assert.rejects(async () => shared.recording().connector.recordRelayExpired({ intentId: seeded.intentId }, supplied), invalid);
  }
  assert.equal(op.signs(), 0); assert.equal(f.signs(), connectorSigns); assert.equal(calls, 0);
  assert.deepEqual(f.historyBytes(), before);
});

test('RecordRead actual operator foreign fixed slot cannot borrow the real chain storage id', async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending('host-foreign-slot'); let calls = 0;
  const binding = { slot: 'foreign-fixed-slot', id: f.storageBinding.id };
  const op = await operator(t, f, () => { calls++; return true; }, { binding });
  const before = f.historyBytes();
  await assert.rejects(async () => op.handle.record(command(seeded.intentId, 'foreign-slot')), unavailable);
  assert.equal(op.signs(), 1); assert.equal(calls, 0); assert.deepEqual(f.historyBytes(), before);
  assert.equal(f.state().relays.get(seeded.intentId).held, false);
});

for (const route of ['queued', 'step']) test(`RecordRead actual ${route} connector captures selector before SIGN/queue lifetime`, { timeout: 15_000 }, async t => {
  const entered = deferred(), release = deferred(); let park = false, written;
  const f = await createRelayFixture(t, { async connectorSignHash(hash, sign) {
    if (park) { entered.resolve(); await release.promise; } return sign(hash);
  } });
  const old = await f.seedOverdue(`host-lifetime-${route}`), seen = [];
  const shared = await f.openShared({ relayDispatchNotStarted(id, facts) { seen.push({ id, facts }); return true; } });
  const supplied = selectorFor(old.intentId); park = true;
  const pending = route === 'queued'
    ? shared.recording().connector.recordRelayExpired({ intentId: old.intentId }, supplied).then(result => { written = result; })
    : shared.run(f.operation('host-lifetime-run'), f.adapter(), hooksWith(async (_context, writer) => {
      written = await writer.recordRelayExpired({ intentId: old.intentId }, supplied);
      return { status: 'NOT_DISPATCHED', reason: 'TARGETED_SELECTOR_LIFETIME' };
    }));
  try {
    await enteredBeforeCompletion(entered, pending);
    supplied.operationId = 'intent:foreign-after-queue'; supplied.packedItem = { finalPosition: 0 };
  } finally { park = false; release.resolve(); }
  await pending;
  assert.equal(seen.length, 1);
  checkEnvelope(seen[0].id, seen[0].facts, stateBefore(f, written.eventId), f.storageBinding);
  assert.equal(f.rows(old.intentId).at(-1).event.id, written.eventId);
});

test('RecordRead actual operator movement during SIGN cannot authorize with old facts; a fresh retry projects the new head', { timeout: 15_000 }, async t => {
  const f = await createRelayFixture(t), seeded = await f.seedPending('host-moved'), entered = deferred(), release = deferred(), seen = []; let park = true;
  const op = await operator(t, f, (id, facts) => { seen.push({ id, facts }); return true; },
    { async signHash(hash, sign) { if (park) { entered.resolve(); await release.promise; } return sign(hash); } });
  const input = command(seeded.intentId, 'moved'), running = op.handle.record(input, selectorFor(seeded.intentId));
  let peerBytes;
  try {
    await enteredBeforeCompletion(entered, running);
    await f.owner.createAgent({ id: 'record-read-peer' }); peerBytes = f.historyBytes();
  } finally { park = false; release.resolve(); }
  await assert.rejects(running, error => error?.code === 'HISTORY_CONFLICT' && error.mayHaveCommitted === false);
  assert.equal(seen.length, 0); assert.deepEqual(f.historyBytes(), peerBytes);
  const fresh = f.state(), query = op.handle.recordReadFacts(selectorFor(seeded.intentId));
  assert.deepEqual(data(query.head), data(fresh.head));
  const result = await op.handle.record(input, selectorFor(seeded.intentId));
  assert.equal(seen.length, 1); checkEnvelope(seen[0].id, seen[0].facts, fresh, f.storageBinding);
  assert.equal(f.rows(seeded.intentId).at(-1).event.id, result.eventId);
});

for (const over of [false, true]) test(`RecordRead actual operator and queued connector whole-envelope byte boundary: ${over ? 'over65536 refuses before host/noappend' : 'under65536 delivers exact frozen data'}`, { timeout: 60_000 }, async t => {
  const b = await nearByteLimit(t, `host-byte-${over}`, over), { f, binding } = b, seen = [];
  const op = await operator(t, f, (id, facts) => { seen.push({ route: 'operator', id, facts }); return true; }, { binding });
  const input = command(b.intentId, `byte-${over}`, { kind: 'RESCHEDULED', expiresAt: f.clock.now() + 2000 });
  const beforeOperator = f.historyBytes(), beforeState = f.state();
  if (over) {
    await assert.rejects(async () => op.handle.record(input), unavailable);
    assert.equal(seen.length, 0); assert.deepEqual(f.historyBytes(), beforeOperator);
  } else {
    const result = await op.handle.record(input);
    assert.equal(seen.length, 1); checkEnvelope(b.intentId, seen[0].facts, beforeState, binding);
    assert.deepEqual(data(seen[0].facts), data(b.expected));
    assert.equal(f.rows(b.intentId).at(-1).event.id, result.eventId);
  }
  assert.equal(op.signs(), 1, 'real command SIGN reached before locked capture');
  f.clock.advance(2001);
  const shared = await f.openShared({ storageBinding: binding,
    relayDispatchNotStarted(id, facts) { seen.push({ route: 'connector', id, facts }); return true; } });
  const beforeConnector = f.historyBytes(), connectorSigns = f.signs(), connectorState = f.state();
  if (over) {
    await assert.rejects(async () => shared.recording().connector.recordRelayExpired({ intentId: b.intentId }), unavailable);
    assert.equal(seen.length, 0); assert.deepEqual(f.historyBytes(), beforeConnector);
  } else {
    const result = await shared.recording().connector.recordRelayExpired({ intentId: b.intentId });
    assert.equal(seen.length, 2); checkEnvelope(b.intentId, seen[1].facts, connectorState, binding);
    assert.equal(f.rows(b.intentId).at(-1).event.id, result.eventId);
  }
  assert.equal(f.signs() - connectorSigns, 1, 'real connector SIGN reached before locked capture');
});
