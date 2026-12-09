// Real relay r4 fixtures. These use the ordinary owner/shared-Core surfaces;
// no stand-in, fabricated admission, replay-state injection or writer escape.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./tmp.mjs";

const core = await import("../../src/index.ts");
const { generateKeyPair, signHashWith } = await import("../../src/crypto/suites.ts");
const { openGatewaySharedCore } = await import("../../src/store.ts");
const { relayAuthorizationHash, relayCommandRowId } = await import("../../src/events.ts");
const { refusalChallenge } = await import("../../src/session-auth.ts");
const { hashCanonical } = await import("../../src/hash.ts");

const ROW_TYPES = new Set(["RELAY_INTENT_RECORDED", "RELAY_RESULT_RECORDED", "RELAY_COMPENSATION_RECORDED"]);
export const deferred = () => {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
};
export const turn = () => new Promise((resolve) => setImmediate(resolve));
export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export const closedStep = (error) => error?.code === "INVALID_INPUT" && error?.detail?.reason === "RELAY_STEP_CLOSED";
export const hooksWith = (beforeInvoke) => ({ resumeUndispatched: true, noDispatchStart: () => true, beforeInvoke });

export function relayAdapter({ submit, reconcile } = {}) {
  const simulator = core.createSimulatedAdapter();
  return {
    adapterProfile: simulator.adapterProfile,
    submit: submit ?? ((value) => simulator.submit(value)),
    reconcile: reconcile ?? ((value) => simulator.reconcile(value)),
  };
}

/** Sign a replay vector on an existing accepted prefix; do not append it. */
export async function signedRelayRow({ type, data, events, sessionId, signHash, eventId, timestamp }) {
  assert.ok(ROW_TYPES.has(type));
  const replayed = core.replay(events);
  assert.equal(replayed.status, "ACCEPTED", `${replayed.code}: ${replayed.reason}`);
  const state = replayed.state, session = state.runtimeSessions.get(sessionId);
  assert.ok(session, `prefix has no admitted session ${sessionId}`);
  const operator = type === "RELAY_COMPENSATION_RECORDED" && data.kind !== "EXPIRED";
  const id = eventId ?? (operator ? relayCommandRowId(data.intentId, data.commandId) : `fixture:${type}:${state.head.position + 1}`);
  const event = { id, type, timestamp: timestamp ?? state.head.canonicalTime, data: {
    expectedHistoryHead: state.head, runtimeSessionId: sessionId, credentialKeyId: session.credentialKeyId,
    controlEpoch: session.controlEpoch, ...data,
  } };
  // Explicit data overrides allow correctly signed negative vectors (for
  // example unknown storage or a wrong admission) rather than bad signatures.
  const hash = relayAuthorizationHash(state.genesis.domain, event, state.head);
  const signature = await signHash(hash);
  return Object.freeze({ ...event, data: Object.freeze({ ...event.data, relayAuthorization: Object.freeze({ hash, signature }) }) });
}

/**
 * Populate an existing fixture history through ordinary shared-Core runs.
 * Caller supplies full LocalOperation/termsCommitment and separately retains
 * the matching gateway request in its own storage helper. One shared store is
 * reused for queue/sweep fixtures; no new history or internal writer is opened.
 */
export async function openRelayProducer({ owner, local, connectorSigner, storageBinding, relayDispatchNotStarted = () => true }) {
  const shared = await openGatewaySharedCore({ ...local, connectorSigner, storageBinding, relayDispatchNotStarted });
  const runStep = async (operation, step) => {
    let written;
    const result = await shared.run(operation, relayAdapter(), hooksWith(async (_context, relay) => {
      written = await step(relay);
      return { status: "NOT_DISPATCHED", reason: "FIXTURE_PENDING" };
    }));
    assert.equal(result.status, "NOT_DISPATCHED", JSON.stringify(result));
    assert.equal(typeof written?.eventId, "string", JSON.stringify(written));
    return { operation, op: operation, intentId: operation.intentId, shared, eventId: written.eventId };
  };
  const seedPending = (operation, { target = "target:test", expiresAt = local.now() + 60_000 } = {}) =>
    runStep(operation, (relay) => relay.recordRelayIntent({ intentId: operation.intentId, target, expiresAt }));
  const anchorPending = (operation, { reportDigest, statementHead } = {}) => {
    const current = core.replay(owner.exportHistory()).state.head;
    const head = statementHead ?? { hash: current.hash, position: current.position };
    return runStep(operation, (relay) => relay.recordRelayResult({ intentId: operation.intentId,
      reportDigest: reportDigest ?? hashCanonical({ syntheticFixture: operation.intentId, head }, "sha256"), statementHead: head }));
  };
  const seedAnchored = async (operation, options = {}) => {
    const intent = await seedPending(operation, options);
    const anchored = await anchorPending(operation, options);
    return { ...anchored, intentEventId: intent.eventId };
  };
  return Object.freeze({ shared, seedPending, anchorPending, seedAnchored, close: () => shared.close() });
}

/**
 * createRelayFixture(t, { witness=false, connectorSignHash? })
 *
 * connectorSignHash(hash, sign) may park or refuse a connector signature; sign
 * is the real fixture key's signer. A Core test's explicit boolean host callback
 * is synthetic host evidence. Gateway folder/retained-request evidence lives
 * in the gateway relay-storage-fixture, not in this helper.
 */
export async function createRelayFixture(t, options = {}) {
  const directory = tracked(mkdtempSync(join(tmpdir(), "irontrellis-real-relay-")));
  const handles = new Set();
  let owner, tick = 100, connectorSigns = 0;
  t.after(async () => {
    // Each test asserts its own close/failure outcome. Cleanup still drains all
    // admitted handles when a primary assertion fails while one is in flight.
    await Promise.allSettled([...handles].map((handle) => handle.close()));
    await owner?.close();
    rmSync(directory, { recursive: true, force: true });
  });
  const clock = Object.freeze({
    now: () => tick,
    set(value) { assert.ok(Number.isSafeInteger(value) && value >= tick); tick = value; },
    advance(amount) { assert.ok(Number.isSafeInteger(amount) && amount >= 0); tick += amount; return tick; },
  });
  const config = {
    historyFile: join(directory, "history.jsonl"), domain: core.createLocalDomain(),
    owner: "operations", controller: "operator", now: clock.now,
    witness: options.witness ?? false, versionSet: "2.4",
  };
  owner = await core.createLocalAttemptOwner(config);
  const actorPair = generateKeyPair("ed25519", "key:relay-actor");
  const connectorPair = generateKeyPair("ed25519", "key:relay-connector");
  const operatorPair = generateKeyPair("ed25519", "key:relay-operator");
  for (const [agent, session, key, pair] of [
    ["bea", "session:actor", "key:relay-actor", actorPair],
    ["connector", "session:connector", "key:relay-connector", connectorPair],
    ["relay-operator", "session:operator", "key:relay-operator", operatorPair],
  ]) {
    await owner.createAgent({ id: agent });
    await owner.admitRuntime({ session, agent, epoch: 1, key, credential: pair.credential, expiresAt: 10_000_000 });
  }
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: 9_000_000 });
  const storageBinding = Object.freeze({ slot: "attempts", id: "0x" + "ab".repeat(32) });
  await owner.advanceStorageGeneration({ slot: storageBinding.slot, storageId: storageBinding.id, reason: "relay-fixture" });
  await owner.setRelayPolicy({ connectorSession: "session:connector", operatorSession: "session:operator", reason: "relay-fixture" });
  const local = { ...config, session: "session:actor", signHash: signHashWith(actorPair) };
  const connectorSign = signHashWith(connectorPair);
  const connectorSigner = Object.freeze({
    session: "session:connector",
    signHash(hash) {
      connectorSigns++;
      return options.connectorSignHash === undefined ? connectorSign(hash) : options.connectorSignHash(hash, connectorSign);
    },
  });
  const operatorSigner = Object.freeze({ session: "session:operator", signHash: signHashWith(operatorPair) });
  const events = () => owner.exportHistory();
  const state = () => core.replay(events()).state;
  const head = () => { const current = state().head; return { hash: current.hash, position: current.position }; };
  const rows = (intentId) => events().map((event, index) => ({ event, index }))
    .filter(({ event }) => ROW_TYPES.has(event.type) && (intentId === undefined || event.data.intentId === intentId));
  const operation = (label) => ({
    id: `operation:${label}`, intentId: `intent:${label}`, action: "read", resource: "incident:42",
    role: "reviewer", tenure: "shift:1", termsCommitment: core.commitTerms({ subject: `relay ${label}` }),
  });
  const intentInput = (intentId, { target = "target:test", expiresAt = tick + 60_000 } = {}) => ({ intentId, target, expiresAt });
  const resultInput = (intentId) => ({
    intentId, reportDigest: core.commitTerms({ syntheticReportFor: intentId, statementHead: head() }), statementHead: head(),
  });
  const openShared = async (extra = {}) => {
    const shared = await openGatewaySharedCore({ ...local, connectorSigner, storageBinding, relayDispatchNotStarted: () => true, ...extra });
    handles.add(shared);
    return shared;
  };
  const seedPending = async (label, { expiresAt = tick + 60_000 } = {}) => {
    const op = operation(label), shared = await openShared();
    let written;
    const result = await shared.run(op, relayAdapter(), hooksWith(async (_context, relay) => {
      written = await relay.recordRelayIntent(intentInput(op.intentId, { expiresAt }));
      return { status: "NOT_DISPATCHED", reason: "FIXTURE_PENDING" };
    }));
    assert.equal(result.status, "NOT_DISPATCHED", JSON.stringify(result));
    assert.equal(typeof written?.eventId, "string", JSON.stringify(written));
    assert.equal(state().relays.get(op.intentId)?.status, "PENDING");
    return { op, operation: op, intentId: op.intentId, shared, eventId: written.eventId, expiresAt };
  };
  const seedOverdue = async (label) => {
    const seeded = await seedPending(label, { expiresAt: tick + 20 });
    clock.set(seeded.expiresAt + 1);
    return seeded;
  };
  const vectorState = (prefix) => {
    const replayed = core.replay(prefix);
    assert.equal(replayed.status, "ACCEPTED", `${replayed.code}: ${replayed.reason}`);
    return replayed.state;
  };
  // Real signatures for replay vectors, never a production writer hook. A test
  // may supply a different accepted prefix or chosen id to target replay rules.
  const signedCompensation = async (input, { events: prefix = events(), eventId, timestamp } = {}) => {
    const s = vectorState(prefix), chain = s.relays.get(input.intentId);
    assert.ok(chain, "signedCompensation needs an actual relay chain in the accepted prefix");
    const expired = input.kind === "EXPIRED";
    const selected = s.runtimeSessions.get(expired ? connectorSigner.session : operatorSigner.session);
    assert.ok(selected);
    const commandId = input.commandId ?? `fixture:${hashCanonical([input.intentId, input.kind, input.reason, input.expiresAt ?? null], "sha256")}`;
    const id = eventId ?? (expired ? `fixture:expiry:${s.head.position}` : relayCommandRowId(input.intentId, commandId));
    const at = timestamp ?? Math.max(tick, s.head.canonicalTime);
    const event = { id, type: "RELAY_COMPENSATION_RECORDED", timestamp: at, data: {
      intentId: input.intentId, kind: input.kind, seq: chain.seq + 1, reason: input.reason,
      ...(expired ? {} : { commandId }), ...(Object.hasOwn(input, "expiresAt") ? { expiresAt: input.expiresAt } : {}),
      expectedHistoryHead: s.head, runtimeSessionId: selected.id,
      credentialKeyId: selected.credentialKeyId, controlEpoch: selected.controlEpoch,
    } };
    const hash = relayAuthorizationHash(s.genesis.domain, event, s.head);
    const signature = await (expired ? connectorSign : operatorSigner.signHash)(hash);
    return Object.freeze({ ...event, data: Object.freeze({ ...event.data, relayAuthorization: Object.freeze({ hash, signature }) }) });
  };
  const signedOrdinaryEvent = async ({ eventId, events: prefix = events() }) => {
    assert.equal(typeof eventId, "string");
    const s = vectorState(prefix), selected = s.runtimeSessions.get(connectorSigner.session), at = Math.max(tick, s.head.canonicalTime);
    assert.ok(selected);
    const data = {
      refusalId: `refusal:collision:${s.head.position}`, refusalSource: "CONNECTOR",
      request: { actorId: "connector", action: "fixture-id-collision", resource: "incident:42", claimedAt: at },
      evaluationTime: at, expectedHistoryHead: s.head, decision: "DENY", code: "CONNECTOR_REFUSED",
      connector: { connectorId: "connector", refusalCode: "UPSTREAM_TEST", detailDigest: core.commitTerms({ eventId }) },
      runtimeSessionId: selected.id, credentialKeyId: selected.credentialKeyId, controlEpoch: selected.controlEpoch,
    };
    const hash = hashCanonical(refusalChallenge(s.genesis.domain, data, { id: eventId, timestamp: at }), "sha256");
    const signature = await connectorSign(hash);
    return Object.freeze({ id: eventId, type: "REQUEST_REFUSED", timestamp: at,
      data: Object.freeze({ ...data, refusalAuthorization: Object.freeze({ hash, signature }) }) });
  };
  return {
    directory, owner, local, connectorSigner, operatorSigner, storageBinding, clock,
    operation, adapter: relayAdapter, openShared, intentInput, resultInput, seedPending, seedOverdue,
    state, head, rows, events, signedCompensation, signedOrdinaryEvent,
    snapshot: () => ({ events: events(), state: state(), head: head(), bytes: readFileSync(config.historyFile) }),
    signs: () => connectorSigns, historyBytes: () => readFileSync(config.historyFile),
  };
}
