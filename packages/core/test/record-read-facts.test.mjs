// Design03 common record semantics. Deliberately modified map entries below are
// pure-projector rejection inputs, never injected into a live Core or history.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EngineError } from '../src/errors.ts';
import { createRelayFixture, hooksWith } from './support/relay-fixture.mjs';
import * as core from '../src/index.ts';
import { storageGenerationView } from '../src/state.ts';
import { factsView, itemSource, verifyFamily, verifyItem } from '../../mcp-gateway/src/verify-family.ts';
import { hash } from '../../mcp-gateway/src/data.ts';
import {
  captureRecordReadSelector, recordReadSelectorFor,
  projectRecordReadFacts, projectRelayHostFacts,
} from '../src/record-read-facts.ts';

const data = value => JSON.parse(JSON.stringify(value));
const own = (value, key) => Object.hasOwn(value, key);
const unavailable = error => error?.code === 'READ_UNAVAILABLE' && error.mayHaveCommitted === false;
const invalid = error => error?.code === 'INVALID_INPUT' && error.mayHaveCommitted === false;
const historyId = state => state.eventHistoryHashes[0];
const selected = intentId => captureRecordReadSelector({ operationId: intentId, packedItem: null });
const compact = (f, intentId, binding = f.storageBinding) => {
  const state = f.state();
  return projectRecordReadFacts(state, historyId(state), binding, selected(intentId));
};
function frozenTree(value) {
  if (value === null || typeof value !== 'object') return;
  assert.equal(Object.isFrozen(value), true);
  for (const child of Object.values(value)) frozenTree(child);
}
// Independent consumed-field oracle over the general public query. It keeps
// own-member absence and real result kind rather than normalizing either.
function restriction(full) {
  const answer = { intentId: full.intentId, historyId: full.historyId, head: full.head };
  if (own(full, 'admission')) {
    const a = full.admission;
    answer.admission = { admissionEventId: a.admissionEventId, admissionEventPosition: a.admissionEventPosition,
      admissionHead: a.admissionHead, adapterIdentity: { idempotencyKey: a.adapterIdentity.idempotencyKey,
        submissionFingerprint: a.adapterIdentity.submissionFingerprint } };
  }
  if (own(full, 'declaration')) answer.declaration = { data: own(full.declaration.data, 'termsCommitment')
    ? { termsCommitment: full.declaration.data.termsCommitment } : {} };
  if (own(full, 'consumption')) {
    const c = full.consumption, r = c.acknowledgment.result;
    answer.consumption = { eventId: c.eventId, eventPosition: c.eventPosition, acknowledgment: {
      result: { kind: r.kind, ...(own(r, 'reportDigest') ? { reportDigest: r.reportDigest } : {}) } } };
  }
  if (own(full, 'lapse')) answer.lapse = { eventId: full.lapse.eventId, position: full.lapse.position };
  for (const key of ['storageGeneration', 'storageAdmissions', 'packedItemFacts']) if (own(full, key)) answer[key] = full[key];
  return data(answer);
}
async function consumed(t, label, remote = false) {
  const f = await createRelayFixture(t), shared = await f.openShared(), op = f.operation(label);
  let adapter = f.adapter(), packedFiles;
  if (remote) {
    const profile = core.approvedAdapterProfileForPolicy(f.state().genesis.adapterPolicyHash, core.REMOTE_SERVICE_REPORT_ADAPTER_ID);
    adapter = { adapterProfile: profile, async submit(submission) {
      const { identity } = core.admittedSubmissionIdentity(submission);
      const attempt = { version: 'irontrellis-mcp-attempt/1', terms: { subject: `relay ${label}` }, identity };
      const report = { version: 'irontrellis-mcp-response/1', identity, attemptDigest: hash(attempt) };
      const stem = op.intentId.slice(op.intentId.indexOf(':') + 1);
      packedFiles = [
        { name: `${stem}.attempt.json`, bytes: Buffer.from(JSON.stringify(attempt)) },
        { name: `${stem}.report.json`, bytes: Buffer.from(JSON.stringify(report)) },
      ];
      const acknowledgment = core.createRemoteServiceReportAcknowledgment(identity, hash(report));
      return { status: 'SUBMITTED', idempotencyKey: identity.idempotencyKey, submissionFingerprint: identity.submissionFingerprint,
        evidence: core.adapterAcknowledgmentEvidence(identity, acknowledgment), acknowledgment };
    },
    reconcile() { throw new Error('fresh accepted submission must not reconcile'); } };
  }
  const result = await shared.run(op, adapter, hooksWith(async () => ({ status: 'READY' })));
  assert.equal(result.invocation?.status, 'SUBMITTED', JSON.stringify(result));
  const state = f.state();
  assert.equal(state.intentConsumptions.has(op.intentId), true, 'real accepted consumption was written');
  return { f, shared, op, state, packedFiles };
}

test('RecordRead selector: closed own data is detached/frozen; default null and exact operation identity are explicit', () => {
  const caller = { operationId: 'intent:selector', packedItem: { finalPosition: 12,
    permit: { approvedPosition: 9, generationId: '0x' + 'ab'.repeat(32) } } };
  const captured = captureRecordReadSelector(caller);
  caller.operationId = 'intent:changed'; caller.packedItem.finalPosition = 20; caller.packedItem.permit.approvedPosition = 11;
  assert.deepEqual(data(captured), { operationId: 'intent:selector', packedItem: { finalPosition: 12,
    permit: { approvedPosition: 9, generationId: '0x' + 'ab'.repeat(32) } } });
  frozenTree(captured);
  assert.deepEqual(data(recordReadSelectorFor('intent:default')), { operationId: 'intent:default', packedItem: null });
  assert.deepEqual(data(recordReadSelectorFor('intent:selector', captured)), data(captured));
  assert.throws(() => recordReadSelectorFor('intent:other', captured), invalid);
});

test('RecordRead selector: malformed, active, inherited, proxy, extra and present-undefined members refuse unread', () => {
  let reads = 0, traps = 0;
  const getter = { operationId: 'intent:bad', get packedItem() { reads++; return null; } };
  const proxy = new Proxy({ operationId: 'intent:bad', packedItem: null }, {
    get() { traps++; throw new Error('proxy read'); }, ownKeys() { traps++; throw new Error('proxy keys'); },
    getPrototypeOf() { traps++; throw new Error('proxy prototype'); }, getOwnPropertyDescriptor() { traps++; throw new Error('proxy descriptor'); },
  });
  const bad = [null, [], {}, { operationId: 'intent:bad' }, { operationId: 'intent:bad', packedItem: undefined },
    { operationId: 'intent:bad', packedItem: null, extra: true }, getter, proxy,
    Object.assign(Object.create({ packedItem: null }), { operationId: 'intent:bad' }),
    { operationId: 'intent:bad', packedItem: { finalPosition: -1 } },
    { operationId: 'intent:bad', packedItem: { finalPosition: 0, permit: undefined } },
    { operationId: 'intent:bad', packedItem: null, [Symbol('extra')]: 1 }];
  for (const [index, value] of bad.entries()) assert.throws(() => captureRecordReadSelector(value), invalid, `closed input ${index}`);
  assert.equal(reads, 0); assert.equal(traps, 0);
});

test('RecordRead common projection: real pending/general parity, broad general fields retained, no raw data leaks', async t => {
  const f = await createRelayFixture(t), pending = await f.seedPending('record-read-pending');
  const full = pending.shared.operationFacts(pending.intentId), answer = compact(f, pending.intentId);
  assert.deepEqual(data(answer), restriction(full));
  for (const key of ['admissionPrefixHash', 'recordedEffect', 'dispatchEvidence', 'anchorHashes']) assert.equal(own(full, key), true, key);
  for (const key of ['relay', 'admissionPrefixHash', 'outcome', 'obligationStatus', 'recordedEffect', 'dispatchEvidence', 'anchorHashes', 'storagePublication']) {
    assert.equal(own(answer, key), false, `compact excludes ${key}`);
  }
  assert.deepEqual(Object.keys(answer.admission).sort(), ['adapterIdentity', 'admissionEventId', 'admissionEventPosition', 'admissionHead']);
  assert.deepEqual(Object.keys(answer.admission.adapterIdentity).sort(), ['idempotencyKey', 'submissionFingerprint']);
  assert.deepEqual(Object.keys(answer.declaration.data), ['termsCommitment']);
  assert.equal(own(answer, 'consumption'), false); assert.equal(own(answer, 'lapse'), false);
  assert.equal(own(answer, 'packedItemFacts'), false); frozenTree(answer);
  assert.deepEqual(data(answer.storageGeneration), data(storageGenerationView(f.state(), f.storageBinding)));
  assert.equal(answer.storageAdmissions, f.state().intentAdmissions.size);
});

test('RecordRead common query optionality: actual unknown/nonadmitted and unbound; no-own-terms distinction is pure-unit only', async t => {
  const f = await createRelayFixture(t), shared = await f.openShared(), state = f.state(), intentId = 'intent:unknown';
  const full = shared.operationFacts(intentId), unknown = projectRecordReadFacts(state, historyId(state), f.storageBinding, selected(intentId));
  assert.deepEqual(data(unknown), restriction(full));
  for (const key of ['admission', 'declaration', 'consumption', 'lapse', 'packedItemFacts']) assert.equal(own(unknown, key), false, key);
  const unboundShared = await f.openShared({ storageBinding: undefined });
  const unbound = projectRecordReadFacts(state, historyId(state), undefined, selected(intentId));
  assert.deepEqual(data(unbound), restriction(unboundShared.operationFacts(intentId)));
  for (const key of ['storageGeneration', 'storageAdmissions', 'packedItemFacts']) assert.equal(own(unbound, key), false, key);
  // LocalOperation requires termsCommitment. Distinguish the common optional
  // member only as a pure-projector input; this copy is never installed in a
  // store or claimed to be a live query, accepted history, or Relay-host case.
  const pending = await f.seedPending('absence-unit'), real = f.state(), original = real.intentDeclarations.get(pending.intentId);
  assert.equal(own(original.data, 'termsCommitment'), true);
  const unitData = { ...original.data }; delete unitData.termsCommitment;
  const unit = { ...real, intentDeclarations: new Map(real.intentDeclarations).set(pending.intentId, { ...original, data: unitData }) };
  const answer = projectRecordReadFacts(unit, historyId(real), f.storageBinding, selected(pending.intentId));
  assert.equal(own(answer, 'declaration'), true); assert.equal(own(answer.declaration.data, 'termsCommitment'), false);
  assert.equal(own(f.state().intentDeclarations.get(pending.intentId).data, 'termsCommitment'), true, 'the live state still has its authentic commitment');
});

for (const remote of [false, true]) test(`RecordRead real consumption parity: ${remote ? 'REMOTE_SERVICE_REPORTED SHA256' : 'SIMULATED_SUBMISSION with genuine report-digest absence'}`, async t => {
  const { f, shared, op, state } = await consumed(t, `record-read-consumed-${remote}`, remote);
  const full = shared.operationFacts(op.intentId), answer = compact(f, op.intentId), actual = state.intentConsumptions.get(op.intentId);
  assert.deepEqual(data(answer), restriction(full));
  assert.equal(answer.consumption.acknowledgment.result.kind, remote ? 'REMOTE_SERVICE_REPORTED' : 'SIMULATED_SUBMISSION');
  assert.equal(own(answer.consumption.acknowledgment.result, 'reportDigest'), remote);
  assert.equal(own(answer.consumption.acknowledgment, 'schemaVersion'), false, 'generic acknowledgment fields are not copied');
  if (remote) assert.deepEqual(data(answer.consumption.acknowledgment.result.reportDigest), data(actual.acknowledgment.result.reportDigest));
  else assert.equal(own(full.consumption.acknowledgment.result, 'submissionReference'), true, 'the broader accepted result is preserved by General');
  const finalPosition = answer.consumption.eventPosition;
  const selector = captureRecordReadSelector({ operationId: op.intentId, packedItem: { finalPosition,
    permit: { approvedPosition: state.head.position + 1, generationId: '0x' + 'ef'.repeat(32) } } });
  const packed = projectRecordReadFacts(state, historyId(state), f.storageBinding, selector);
  assert.deepEqual(data(packed.packedItemFacts.request), data(selector.packedItem));
  assert.equal(packed.packedItemFacts.permit.head, null, 'beyond-history permit head is genuinely null');
  assert.equal(packed.packedItemFacts.permit.generationRecordedForSlot, false);
  // The final predates this actual slot's first binding, so retention must stay
  // null even though that slot is now bound at the current authenticated head.
  const lateBinding = { slot: 'late-retention', id: '0x' + 'cd'.repeat(32) };
  await f.owner.advanceStorageGeneration({ slot: lateBinding.slot, storageId: lateBinding.id, reason: 'late-record-read-binding' });
  const lateState = f.state(), lateShared = await f.openShared({ storageBinding: lateBinding });
  const lateSelector = captureRecordReadSelector({ operationId: op.intentId, packedItem: { finalPosition } });
  const late = projectRecordReadFacts(lateState, historyId(lateState), lateBinding, lateSelector);
  assert.equal(late.packedItemFacts.retention, null);
  assert.deepEqual(data(late), restriction(lateShared.operationFacts(op.intentId, [], lateSelector.packedItem)));
});

test('RecordRead generic legacy sentinel: unknown general finalPosition0 remains supported; compact null has no own packed facts', async t => {
  const f = await createRelayFixture(t); let general;
  const shared = await f.openShared({ inspectOperation(facts) { general = facts; return {}; } });
  shared.inspectOperationStatus('intent:general-count-only', [], [], { finalPosition: 0 });
  assert.equal(own(general, 'packedItemFacts'), true);
  assert.equal(general.packedItemFacts.request.finalPosition, 0);
  assert.equal(general.storageAdmissions, f.state().intentAdmissions.size);
  assert.equal(own(compact(f, 'intent:general-count-only'), 'packedItemFacts'), false);
});

test('RecordRead pure rejection inputs: both finals, malformed/unsupported result, present-undefined digest are unavailable; verifier refuses foreign packed final', async t => {
  const { f, op, state, packedFiles } = await consumed(t, 'record-read-invalid-unit', true), original = state.intentConsumptions.get(op.intentId);
  const replace = consumption => ({ ...state, intentConsumptions: new Map(state.intentConsumptions).set(op.intentId, consumption) });
  const baseResult = original.acknowledgment.result;
  const malformed = [null, {}, { ...baseResult, kind: 1 }, { ...baseResult, kind: {} },
    { ...baseResult, kind: 'UNSUPPORTED_ADAPTER_RESULT' }, { ...baseResult, kind: '' },
    { kind: 'REMOTE_SERVICE_REPORTED' }, { ...baseResult, reportDigest: undefined },
    { ...baseResult, reportDigest: { algorithm: 'keccak256', value: '0x' + 'ab'.repeat(32) } }];
  for (const [index, result] of malformed.entries()) {
    const changed = replace({ ...original, acknowledgment: { ...original.acknowledgment, result } });
    assert.throws(() => projectRecordReadFacts(changed, historyId(state), f.storageBinding, selected(op.intentId)), unavailable, `malformed result ${index}`);
  }
  // Additional extraction-only vectors preserve the other accepted scalar
  // kinds and genuine reportDigest absence. Their copied surrounding remote
  // profile is deliberately not claimed to be an accepted replay or live ACK.
  const digest = { algorithm: 'sha256', value: '0x' + 'ab'.repeat(32) };
  const otherKinds = [
    { kind: 'SIMULATED_SUBMISSION', submissionReference: original.acknowledgment.submissionFingerprint },
    { kind: 'LOCAL_PACKET_CREATED', manifestDigest: digest },
    { kind: 'LOCAL_ENDPOINT_STATE_CHANGED', transitionDigest: { ...digest, algorithm: 'keccak256' } },
    { kind: 'LOCAL_DOCUMENT_RELEASED', publicationManifestDigest: digest },
  ];
  for (const result of otherKinds) {
    const unitState = replace({ ...original, acknowledgment: { ...original.acknowledgment, result } });
    const projected = projectRecordReadFacts(unitState, historyId(state), f.storageBinding, selected(op.intentId));
    assert.deepEqual(data(projected.consumption.acknowledgment.result), { kind: result.kind }, `extraction-only ${result.kind}`);
  }
  const both = { ...state, admissionLapses: new Map(state.admissionLapses).set(op.intentId, { eventId: 'unit:contradictory-lapse', position: state.head.position }) };
  assert.throws(() => projectRecordReadFacts(both, historyId(state), f.storageBinding, selected(op.intentId)), unavailable);
  // The projector preserves the actual final separately from the packed claim.
  // Premature refusal here masks the verifier's FINAL_REFERENCE_CHANGED verdict.
  const selector = captureRecordReadSelector({ operationId: op.intentId,
    packedItem: { finalPosition: original.eventPosition + 1 } });
  const projected = projectRecordReadFacts(state, historyId(state), f.storageBinding, selector);
  assert.equal(projected.consumption.eventPosition, original.eventPosition);
  assert.equal(projected.consumption.eventId, original.eventId);
  assert.deepEqual(data(projected.packedItemFacts.request), data(selector.packedItem));
  const view = factsView(projected, selector.packedItem, 'keccak256');
  const final = view.final(op.intentId);
  const item = { operationId: op.intentId, files: packedFiles,
    history: { final: { ...final, position: selector.packedItem.finalPosition } } };
  const family = verifyFamily(view, historyId(state), op.intentId, itemSource(item));
  assert.equal(family.ok, true, JSON.stringify(family));
  assert.deepEqual(family.final, final, 'real accepted consumption and its report files verify');
  assert.deepEqual(verifyItem(view, historyId(state), item), {
    ok: false, kind: 'FINAL_REFERENCE_NOT_IN_HISTORY', reason: 'FINAL_REFERENCE_CHANGED',
  });
});

test('RecordRead complete Relay envelope: exact current identities and aliases; repeated storage DAG is copied, not mistaken for a cycle', async t => {
  const f = await createRelayFixture(t), pending = await f.seedPending('record-read-envelope'), state = f.state();
  const selector = selected(pending.intentId), facts = projectRelayHostFacts(state, historyId(state), f.storageBinding, selector);
  assert.deepEqual(Object.keys(facts).sort(), ['recordRead', 'storage', 'termsCommitment']);
  assert.deepEqual(Object.keys(facts.recordRead).sort(), ['operation', 'scope', 'selector']);
  assert.equal(facts.recordRead.scope, 'LOCKED_RELAY_CURRENT');
  assert.deepEqual(data(facts.recordRead.selector), data(selector));
  assert.equal(facts.recordRead.operation.intentId, pending.intentId);
  assert.equal(facts.recordRead.operation.historyId, historyId(state));
  assert.deepEqual(data(facts.recordRead.operation.head), data(state.head));
  assert.deepEqual(data(facts.storage), data(facts.recordRead.operation.storageGeneration));
  assert.notEqual(facts.storage, facts.recordRead.operation.storageGeneration, 'each alias occurrence is independently copied');
  assert.equal(facts.termsCommitment, facts.recordRead.operation.declaration.data.termsCommitment);
  frozenTree(facts);
  assert.deepEqual(data(projectRecordReadFacts(state, undefined, f.storageBinding, selector)), data(facts.recordRead.operation), 'omitted constructor historyId derives the actual authenticated history');
  assert.equal(projectRelayHostFacts(state, undefined, f.storageBinding, selector).recordRead.operation.historyId, historyId(state));
  const foreignHistory = '0x' + 'ef'.repeat(32);
  assert.throws(() => projectRecordReadFacts(state, foreignHistory, f.storageBinding, selector), unavailable);
  assert.throws(() => projectRelayHostFacts(state, foreignHistory, f.storageBinding, selector), unavailable);
  assert.throws(() => projectRelayHostFacts(state, historyId(state), { slot: 'foreign-fixed-slot', id: f.storageBinding.id }, selector), unavailable);
  const cycle = {}; cycle.self = cycle;
  const declaration = state.intentDeclarations.get(pending.intentId);
  const bad = { ...state, intentDeclarations: new Map(state.intentDeclarations).set(pending.intentId,
    { ...declaration, data: { ...declaration.data, termsCommitment: cycle } }) };
  assert.throws(() => projectRelayHostFacts(bad, historyId(state), f.storageBinding, selector), unavailable);
});

// Pure projector error-boundary vectors; these are not accepted histories.
test('RecordRead native changed-during-run classification is preserved; shaped and active errors stay sanitized', () => {
  let traps = 0;
  const active = () => { traps++; throw new Error('error accessor executed'); };
  const native = () => new EngineError('HISTORY_CONFLICT', 'private native text', { reason: 'CHANGED_DURING_RUN', position: 0 });
  const accessorDetail = new EngineError('HISTORY_CONFLICT', 'private', Object.defineProperty({}, 'reason', { get: active }));
  const accessorCode = native(); Object.defineProperty(accessorCode, 'code', { get: active });
  const accessorOuterDetail = native(); Object.defineProperty(accessorOuterDetail, 'detail', { get: active });
  const cases = [
    ['native', native(), true],
    ['other reason', new EngineError('HISTORY_CONFLICT', 'private', { reason: 'OTHER' }), false],
    ['other code', new EngineError('READ_UNAVAILABLE', 'private', { reason: 'CHANGED_DURING_RUN' }), false],
    ['shaped object', { code: 'HISTORY_CONFLICT', detail: { reason: 'CHANGED_DURING_RUN' } }, false],
    ['reason accessor', accessorDetail, false],
    ['code accessor', accessorCode, false],
    ['detail accessor', accessorOuterDetail, false],
    ['proxy error', new Proxy(native(), { get: active, getPrototypeOf: active, getOwnPropertyDescriptor: active }), false],
    ['proxy detail', new EngineError('HISTORY_CONFLICT', 'private', new Proxy({}, { get: active, getOwnPropertyDescriptor: active })), false],
  ];
  for (const [label, thrown, preserve] of cases) {
    const state = Object.defineProperty({}, 'eventHistoryHashes', { get() { throw thrown; } });
    assert.throws(() => projectRecordReadFacts(state, undefined, undefined, selected('intent:error-boundary')), error => {
      assert.equal(error.name, 'IronTrellisError', label);
      assert.equal(error.mayHaveCommitted, false, label);
      assert.equal(error.code, preserve ? 'HISTORY_CONFLICT' : 'READ_UNAVAILABLE', label);
      assert.deepEqual(error.detail, { reason: preserve ? 'CHANGED_DURING_RUN' : 'FACTS_UNAVAILABLE' }, label);
      assert.equal(error.message, error.code, label);
      return true;
    });
  }
  assert.equal(traps, 0, 'no proxy trap or error accessor was evaluated');
});
