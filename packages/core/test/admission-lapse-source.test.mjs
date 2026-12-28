// Focused source-level controls; end-to-end writer and signature tests exercise the complete dispatch path.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { test } from "node:test";
import { FORMAT2_2_VERSIONS, FORMAT2_3_VERSIONS, validateEvent } from "../src/events.ts";
import { admittedAuthorityLimits, admissionLapseFailure, createReplayState, hasAdmissionDispatchEvidence, indexDispatchEffect, indexDispatchMatch, recordCounterpartyEnvelope, ownerAdmissionLapseCandidate, recordAdmissionLapse, visibleAdmissionLapses } from "../src/state.ts";
import { accountCapacity, capacityVerdict, newCapacityLedger, reservationDelta } from "../src/capacity.ts";
import { budgetCheckForAdmitted, usageKey } from "../src/budgets.ts";

const hash = `0x${"1".repeat(64)}`;
const event = () => ({ id: "lapse:1", type: "ADMISSION_LAPSE_RECORDED", timestamp: 10, data: {
  intentId: "intent:1", evidenceReference: { eventId: "admit:1", type: "TRANSACTION_INTENT_ADMITTED", position: 0, recordHash: hash },
  lapses: [{ cause: "REVOKED", authorityId: "grant:1" }, { cause: "FENCED" }], observation: "NOT_DISPATCHED_BY_THIS_HOST",
} });
const state = () => {
  const s = createReplayState("irontrellis-event/2");
  s.genesis = { versions: FORMAT2_3_VERSIONS };
  s.events.push({ id: "admit:1", type: "TRANSACTION_INTENT_ADMITTED", timestamp: 1, data: { authorizationProof: { controllingAuthorityIds: ["grant:1"] } } });
  s.eventHistoryHashes.push(hash);
  s.intentAdmissions.set("intent:1", { intentId: "intent:1", admissionEventId: "admit:1", admissionEventPosition: 0,
    admissionHead: { hash, position: 0, canonicalTime: 1 } });
  s.authorities.set("grant:1", { grant: { constraints: {} }, revocationEventPosition: 0 });
  return s;
};

test('history evidence blocks no-dispatch closure only for the matching admission', () => {
  const s = state();
  assert.equal(hasAdmissionDispatchEvidence(s, 'intent:1'), false);
  s.outcomeObservations.set('intent:other', [{}]);
  s.effects.set('effect:other', { intentId: 'intent:other' }); indexDispatchEffect(s, 'intent:other');
  s.reconciliationObservations.set('observation:other', { match: { result: 'MATCHED', position: 9 } }); indexDispatchMatch(s, {result:'MATCHED',position:9});
  assert.equal(hasAdmissionDispatchEvidence(s, 'intent:1'), false);
  s.reconciliationObservations.set('observation:matching', { match: { result: 'MATCHED', position: 0 } }); indexDispatchMatch(s, {result:'MATCHED',position:0});
  assert.equal(hasAdmissionDispatchEvidence(s, 'intent:1'), true);
  s.reconciliationObservations.delete('observation:matching'); s.recordRefs.delete('dispatchMatchedPosition\u00000');
  s.outcomeObservations.set('intent:1', [{}]);
  assert.equal(hasAdmissionDispatchEvidence(s, 'intent:1'), true);
});

test('reconciliation matches the admitted event and ignores other positions', () => {
  const s = state(), admission = s.intentAdmissions.get('intent:1');
  admission.admissionEventPosition = 4;
  admission.admissionHead.position = 4;
  s.reconciliationObservations.set('before', { match: { result: 'MATCHED', position: 3 } }); indexDispatchMatch(s, {result:'MATCHED',position:3});
  assert.equal(hasAdmissionDispatchEvidence(s, 'intent:1'), false);
  s.reconciliationObservations.set('admission', { match: { result: 'MATCHED', position: 4 } }); indexDispatchMatch(s, {result:'MATCHED',position:4});
  assert.equal(hasAdmissionDispatchEvidence(s, 'intent:1'), true);
  assert.equal(hasAdmissionDispatchEvidence(s, 'missing'), true);
});

test('owner candidate requires a fenced admitted session and refuses existing dispatch evidence', () => {
  const s = state(), admission = s.intentAdmissions.get('intent:1');
  Object.assign(admission, { admissionHead: { hash, position: 0, canonicalTime: 1 } });
  const candidate = ownerAdmissionLapseCandidate(s, 'intent:1', 10);
  assert.deepEqual(candidate.evidenceReference, { eventId: 'admit:1', type: 'TRANSACTION_INTENT_ADMITTED', position: 0, recordHash: hash });
  assert.ok(candidate.lapses.some((lapse) => lapse.cause === 'FENCED'));
  assert.equal(candidate.observation, 'NOT_DISPATCHED_BY_THIS_HOST');
  s.outcomeObservations.set('intent:1', [{}]);
  assert.equal(ownerAdmissionLapseCandidate(s, 'intent:1', 10), undefined);
  s.outcomeObservations.clear();
  s.genesis = { versions: FORMAT2_2_VERSIONS };
  assert.equal(ownerAdmissionLapseCandidate(s, 'intent:1', 10), undefined);
});

test("owner lapse has a closed, ordered schema with the exact admission reference", () => {
  assert.equal(validateEvent(event(), "irontrellis-event/2", 3).ok, true);
  const wrong = event(); wrong.data.evidenceReference.kind = "EVENT";
  assert.equal(validateEvent(wrong, "irontrellis-event/2", 3).ok, false);
  const duplicate = event(); duplicate.data.lapses.push({ ...duplicate.data.lapses[0] });
  assert.equal(validateEvent(duplicate, "irontrellis-event/2", 3).ok, false);
  const order = event(); order.data.lapses = [{ cause: "FENCED" }, { cause: "REVOKED", authorityId: "grant:1" }];
  assert.equal(validateEvent(order, "irontrellis-event/2", 3).ok, false);
});

test("lapse validation refuses 2.2, a wrong reference, later evidence, and duplicate closure", () => {
  const s = state(), e = event();
  assert.equal(admissionLapseFailure(s, e), undefined);
  s.genesis = { versions: FORMAT2_2_VERSIONS };
  assert.match(admissionLapseFailure(s, e), /version set 2\.3/);
  s.genesis = { versions: FORMAT2_3_VERSIONS };
  const bad = event(); bad.data.evidenceReference.recordHash = `0x${"2".repeat(64)}`;
  assert.match(admissionLapseFailure(s, bad), /reference/);
  s.effects.set("effect:1", { intentId: "intent:1" }); indexDispatchEffect(s, "intent:1");
  assert.match(admissionLapseFailure(s, e), /evidence/);
  s.effects.clear(); s.recordRefs.delete("dispatchEffectCount\u0000intent:1");
  recordAdmissionLapse(s, e, 1);
  assert.match(admissionLapseFailure(s, e), /closed/);
});

test("session lapse outcome has its own closed shape and shares the closure boundary", () => {
  const e = event();
  e.type = "TRANSACTION_OUTCOME_RECORDED";
  e.data.status = "NOT_DISPATCHED_AUTHORITY_LAPSED";
  e.data.attesterId = "agent:1";
  e.data.recordAuthorization = { runtimeSessionId: "session:1", credentialKeyId: "key:1", controlEpoch: 1,
    hash, signature: `0x${"2".repeat(128)}` };
  assert.equal(validateEvent(e, "irontrellis-event/2", 3).ok, true);
  const wrong = structuredClone(e); wrong.data.noEffect = {};
  assert.equal(validateEvent(wrong, "irontrellis-event/2", 3).ok, false);
  const other = structuredClone(e); other.data.status = "CONFIRMED";
  assert.equal(validateEvent(other, "irontrellis-event/2", 3).ok, false);
  const s = state();
  assert.equal(admissionLapseFailure(s, e), undefined);
  recordAdmissionLapse(s, e, 1);
  assert.match(admissionLapseFailure(s, event()), /closed/);
});

test("an owner lapse closure also refuses a later session lapse closure", () => {
  const s = state(), owner = event();
  assert.equal(admissionLapseFailure(s, owner), undefined);
  recordAdmissionLapse(s, owner, 1);
  const session = event();
  session.id = 'lapse:session';session.type = 'TRANSACTION_OUTCOME_RECORDED';
  session.data.status = 'NOT_DISPATCHED_AUTHORITY_LAPSED';session.data.attesterId = 'agent:1';
  session.data.recordAuthorization = { runtimeSessionId: 'session:1', credentialKeyId: 'key:1', controlEpoch: 1,
    hash, signature: `0x${'2'.repeat(128)}` };
  assert.match(admissionLapseFailure(s, session), /closed/);
});

test("lapse replay rejects a counterparty receipt and a cause outside the admitted authority path", () => {
  const s = state(), e = event();
  recordCounterpartyEnvelope(s, "intent:1", "counterparty:1", hash, "1");
  assert.match(admissionLapseFailure(s, e), /evidence/);
  s.recordRefs.clear();
  s.authorities.set("grant:other", { grant: { constraints: {} }, revocationEventPosition: 0 });
  e.data.lapses = [{ cause: "REVOKED", authorityId: "grant:other" }];
  assert.match(admissionLapseFailure(s, e), /proof path/);
});

test("lapse replay refuses recorded outcome or matching reconciliation evidence", () => {
  const s = state(), e = event();
  s.outcomeObservations.set("intent:1", [{}]);
  assert.match(admissionLapseFailure(s, e), /evidence/);
  s.outcomeObservations.clear();
  s.reconciliationObservations.set("observation:matching", { match: { result: "MATCHED", position: 0 } }); indexDispatchMatch(s, {result:"MATCHED",position:0});
  assert.match(admissionLapseFailure(s, e), /evidence/);
  s.reconciliationObservations.clear(); s.recordRefs.delete("dispatchMatchedPosition\u00000");
  s.reconciliationObservations.set("observation:other", { match: { result: "MATCHED", position: 9 } }); indexDispatchMatch(s, {result:"MATCHED",position:9});
  assert.equal(admissionLapseFailure(s, e), undefined);
});

test("expiry and fencing claims are evaluated at the closure time", () => {
  const s = state(), e = event();
  s.authorities.set("grant:1", { grant: { constraints: { expiresAt: 11 } } });
  e.data.lapses = [{ cause: "EXPIRED", authorityId: "grant:1" }];
  assert.match(admissionLapseFailure(s, e), /not expired/);
  e.timestamp = 11;
  e.data.lapses = [{ cause: "EXPIRED", authorityId: "grant:1" }, { cause: "FENCED" }];
  assert.equal(admissionLapseFailure(s, e), undefined);
  e.data.lapses = [{ cause: "FENCED" }];
  assert.match(admissionLapseFailure(s, e), /incomplete/);
  const admission = s.intentAdmissions.get("intent:1");
  Object.assign(admission, { actorId: "agent:1", runtimeSessionId: "session:1", credentialKeyId: "key:1", controlEpoch: 1,
    roleId: "role:1", roleTenureId: "tenure:1" });
  s.agents.set("agent:1", { currentControlEpoch: 1, terminated: false });
  s.runtimeSessions.set("session:1", { agentId: "agent:1", credentialKeyId: "key:1", controlEpoch: 1, expiresAt: 100 });
  s.roles.set("role:1", { currentTenureId: "tenure:1" });
  s.tenures.set("tenure:1", { closed: false, roleId: "role:1", agentId: "agent:1" });
  assert.match(admissionLapseFailure(s, e), /control is current/);
});

test("visible lapse derivation includes ancestors, sorts reasons and fails closed on missing facts", () => {
  const s = state();
  s.authorities.set("grant:1", { grant: { parentAuthorityId: "grant:0", constraints: { expiresAt: 10 } }, revocationEventPosition: 0 });
  s.authorities.set("grant:0", { grant: { constraints: {} }, revocationEventPosition: 0 });
  const lapses = visibleAdmissionLapses(s, "intent:1", 10);
  assert.deepEqual(lapses, [
    { cause: "REVOKED", authorityId: "grant:0" },
    { cause: "REVOKED", authorityId: "grant:1" },
    { cause: "EXPIRED", authorityId: "grant:1" },
    { cause: "FENCED" },
  ]);
  assert.equal(Object.isFrozen(lapses), true);
  assert.equal(visibleAdmissionLapses(s, "missing", 10), undefined);
  assert.equal(visibleAdmissionLapses(s, "intent:1", -1), undefined);
  s.authorities.delete("grant:0");
  assert.equal(visibleAdmissionLapses(s, "intent:1", 10), undefined);
});

test("an admitted authority charge is counted once; a lower current limit can refuse it", () => {
  const s = state();
  const authority = { grant: { constraints: { maxTransactions: 1, maxCumulativeAmount: 5n } } };
  s.authorities.set("grant:1", authority);
  s.authorityUsage.set("grant:1", { authorityId: "grant:1", admittedTransactionCount: 1, admittedCumulativeAmount: 5n });
  assert.deepEqual(admittedAuthorityLimits(s, "intent:1"), { status: "PASS" });
  authority.grant.constraints.maxCumulativeAmount = 4n;
  assert.deepEqual(admittedAuthorityLimits(s, "intent:1"), { status: "DENY", code: "CUMULATIVE_AMOUNT_EXCEEDED", authorityId: "grant:1" });
  authority.grant.constraints.maxCumulativeAmount = 5n;
  authority.grant.constraints.maxTransactions = 0;
  assert.deepEqual(admittedAuthorityLimits(s, "intent:1"), { status: "DENY", code: "TRANSACTION_COUNT_EXCEEDED", authorityId: "grant:1" });
  s.authorityUsage.clear();
  assert.deepEqual(admittedAuthorityLimits(s, "intent:1"), { status: "UNKNOWN" });
});

test("budget recheck counts the existing charge once, detects a lowered limit and leaves it in the original period", () => {
  const original = createReplayState('irontrellis-event/2'), current = createReplayState('irontrellis-event/2');
  const budget = { budgetId: 'budget:1', status: 'ACTIVE', subjects: { actorIds: null, roleIds: null, actions: null, resources: null },
    metric: null, period: { kind: 'FIXED_WINDOW', lengthMs: 10, originMs: 0, carryUnused: false, carryCap: null },
    amountCap: '5', countCap: 1, perOperationCap: '5', notBefore: null, expiresAt: null,
    firstPeriod: 0, carryBase: null, declaredAtPosition: 0, updatedAtPosition: null, closedAtPosition: null };
  const request = { actorId: 'agent:1', action: 'read', resource: 'resource:1', amount: 5n, claimedAt: 5 };
  original.budgets.set('budget:1', budget);
  current.budgets.set('budget:1', budget);
  current.budgetUsage.set(usageKey('budget:1', 0), { budgetId: 'budget:1', periodIndex: 0, count: 1, amount: '5' });
  assert.equal(budgetCheckForAdmitted(current, original, request, 5, 9), null);
  current.budgets.set('budget:1', { ...budget, countCap: 0 });
  assert.deepEqual(budgetCheckForAdmitted(current, original, request, 5, 9), { code: 'BUDGET_COUNT_EXCEEDED', budgetId: 'budget:1' });
  current.budgetUsage.set(usageKey('budget:1', 1), { budgetId: 'budget:1', periodIndex: 1, count: 2, amount: '10' });
  assert.equal(budgetCheckForAdmitted(current, original, request, 5, 15), null);
  assert.deepEqual(current.budgetUsage.get(usageKey('budget:1', 0)), { budgetId: 'budget:1', periodIndex: 0, count: 1, amount: '5' });
  current.budgets.set('budget:1', { ...budget, perOperationCap: '4' });
  assert.deepEqual(budgetCheckForAdmitted(current, original, request, 5, 15), { code: 'BUDGET_PER_OPERATION_EXCEEDED', budgetId: 'budget:1' });
  original.budgets.clear();
  current.budgets.set('budget:1', { ...budget, amountCap: '20', countCap: 2, perOperationCap: null });
  assert.deepEqual(budgetCheckForAdmitted(current, original, request, 5, 15), { code: 'BUDGET_COUNT_EXCEEDED', budgetId: 'budget:1' });
  current.budgets.set('budget:1', { ...budget, amountCap: '14', countCap: 3, perOperationCap: null });
  assert.deepEqual(budgetCheckForAdmitted(current, original, request, 5, 15), { code: 'BUDGET_AMOUNT_EXCEEDED', budgetId: 'budget:1' });
  current.budgets.set('budget:1', { ...budget, amountCap: '15', countCap: 3, perOperationCap: null });
  assert.equal(budgetCheckForAdmitted(current, original, request, 5, 15), null);
  assert.deepEqual(current.budgetUsage.get(usageKey('budget:1', 1)), { budgetId: 'budget:1', periodIndex: 1, count: 2, amount: '10' });
});

for (const alreadySpent of [false, true]) test(`owner closure uses the outcome reservation when ${alreadySpent ? 'already spent' : 'unused'}`, () => {
  const ledger = newCapacityLedger();
  const event = (type) => ({ id: `event:${type}`, type, timestamp: 1, data: { intentId: 'intent:1' } });
  accountCapacity(ledger, event('TRANSACTION_INTENT_DECLARED'));
  if (alreadySpent) accountCapacity(ledger, event('TRANSACTION_OUTCOME_RECORDED'));
  const reserved = ledger.lifecycleReserved, closing = event('ADMISSION_LAPSE_RECORDED');
  assert.equal(reservationDelta(ledger, closing), alreadySpent ? 0 : -1);
  accountCapacity(ledger, closing);
  assert.equal(ledger.lifecycleReserved, reserved - (alreadySpent ? 0 : 1));
  assert.equal(ledger.capacityIntents.get('intent:1').has('TRANSACTION_OUTCOME_RECORDED'), true);
  assert.equal(reservationDelta(ledger, closing), 0);
  // Declared capacity is full. Absolute physical limits remain in force for all events.
  const s = createReplayState('irontrellis-event/2');
  s.genesis = { versions: FORMAT2_3_VERSIONS, capacity: { maxEvents: 1, maxStateRecords: null } };
  s.events.push(event('TRANSACTION_INTENT_DECLARED'));
  assert.equal(capacityVerdict(s, closing, 128, ledger), undefined);
});
