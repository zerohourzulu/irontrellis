// AT024 native scale. Real signed histories only; no fabricated ReplayState.
// The 16,000-chain fixture is intentionally not launched by this file.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdirSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { createRelayFixture, hooksWith, turn } from './support/relay-fixture.mjs';
import * as core from '../src/index.ts';
import { configuration } from '../src/owner.ts';
import { openHistoryStore } from '../src/store.ts';
import { relayWrites } from '../src/session-writes.ts';
import { relayCommandRowId } from '../src/events.ts';
import { withCompleteValidation } from '../src/h2-boundaries.ts';
import { loadOwnerKeyFile, ownerKeyPathFor } from '../src/signer.ts';

const H = n => '0x' + n.toString(16).padStart(64, '0');
const fingerprint = bytes => createHash('sha256').update(bytes).digest('hex');
const head = state => ({ hash: state.head.hash, position: state.head.position });
const evidence = process.env.IRONTRELLIS_RELAY_SCALE_EVIDENCE_DIR;
function save(name, value, bytes = false) {
  if (evidence === undefined) return;
  mkdirSync(evidence, { recursive: true });
  writeFileSync(join(evidence, name), bytes ? value : JSON.stringify(value, null, 2) + '\n');
}
function folderBytes(path) { let total = 0; for (const entry of readdirSync(path, { withFileTypes: true })) { const file = join(path, entry.name); if (entry.isDirectory()) total += folderBytes(file); else if (entry.isFile()) total += statSync(file).size; } return total; }
function dimensions(value) {
  let nodes = 0; const visit = item => { nodes++; if (item !== null && typeof item === 'object') for (const child of Object.values(item)) visit(child); }; visit(value);
  return { bytes: Buffer.byteLength(JSON.stringify(value)), nodes };
}
function maximum(variant, family, n) {
  if (variant === 'ascii') return String.fromCharCode(65 + family).repeat(122) + String(n).padStart(6, '0');
  return String.fromCodePoint(0x0100 + family).repeat(126) + String.fromCodePoint(0x0100 + Math.floor(n / 80)) + String.fromCodePoint(0x0100 + n % 80);
}
function generatedMaximum(variant, n) { const value = maximum(variant, 4, n); return 'event:' + Array.from(value).slice(6).join(''); }
function dataOnlyFrozen(value) { if (value !== null && typeof value === 'object') { assert.ok(Object.isFrozen(value)); assert.ok(Array.isArray(value) || Object.getPrototypeOf(value) === Object.prototype); for (const child of Object.values(value)) dataOnlyFrozen(child); } else assert.notEqual(typeof value, 'function'); }

function native(store, f, binding, identity, ids = randomUUID) {
  const config = configuration({ ...f.local, ids }), session = store.state().runtimeSessions.get(identity.session); assert.ok(session);
  const writes = relayWrites(store, config, identity.session, session, identity.signHash, undefined, binding);
  return {
    intent: input => withCompleteValidation(store, () => writes.intent(input)),
    result: input => withCompleteValidation(store, () => writes.result(input)),
    compensation: input => withCompleteValidation(store, () => writes.compensation(input, () => {})),
  };
}

// The template is an actual ordinary admission. A public challenge and proposal
// rebuild each new admission with a legal explicit nonce and real actor key.
async function admit(store, f, template, intentId, declarationId, admissionId, nonce) {
  let state = store.state(); const { declarationAuthorization, ...original } = template.declaration.data;
  const binding = { runtimeSessionId: declarationAuthorization.runtimeSessionId, credentialKeyId: declarationAuthorization.credentialKeyId, controlEpoch: declarationAuthorization.controlEpoch };
  const fields = { ...original, intentId, nonce }, declaration = { id: declarationId, type: 'TRANSACTION_INTENT_DECLARED', timestamp: state.head.canonicalTime, data: fields };
  const hash = core.intentDeclarationHash(state.genesis.domain, fields, head(state), binding, declaration);
  store.append({ ...declaration, data: { ...fields, declarationAuthorization: { ...binding, hash, signature: await f.local.signHash(hash) } } });
  state = store.state(); const proof = template.admission.data.authorizationProof, request = proof.request;
  const admissionBinding = { ...binding, roleId: proof.roleId, roleTenureId: proof.roleTenureId, intentId, nonce };
  const challenge = core.createRuntimeAuthorizationChallenge({ domain: state.genesis.domain, request, evaluationTime: 100, policyVersion: state.genesis.policyVersion, historyHead: state.head, binding: admissionBinding });
  const proposal = core.proposeIntentAdmissionState(state, { operationVersion: core.INTENT_ADMISSION_VERSION, expectedHistoryHead: state.head, admissionEventId: admissionId, domain: state.genesis.domain, policyVersion: state.genesis.policyVersion, request, evaluationTime: 100,
    binding: { ...admissionBinding, runtimeSignature: await f.local.signHash(core.hashRuntimeAuthorizationChallenge(challenge, 'sha256')) } });
  assert.equal(proposal.status, 'PROPOSED', JSON.stringify(proposal)); store.append(proposal.admissionEvent);
}

async function setup(t, variant, count) {
  const start = performance.now(), f = await createRelayFixture(t), templateChain = await f.seedPending(`scale-template:${variant}`);
  const events = f.events(), template = { declaration: events.find(e => e.type === 'TRANSACTION_INTENT_DECLARED'), admission: events.find(e => e.type === 'TRANSACTION_INTENT_ADMITTED') };
  const store = openHistoryStore(f.local.historyFile, { signer: loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile)), witness: false }); t.after(() => store.close());
  await native(store, f, f.storageBinding, f.operatorSigner).compensation({ intentId: templateChain.intentId, kind: 'CANCELLED', commandId: 'close-template', reason: 'synthetic setup' });
  let binding = f.storageBinding;
  for (let i = 0; i < 63; i++) {
    const id = H(i + 2); await f.owner.advanceStorageGeneration({ slot: binding.slot, storageId: id, generationId: H(10_000 + i), rebind: { previousStorageId: binding.id }, reason: 'synthetic scale rebind' }); binding = { slot: binding.slot, id };
  }
  const retiredAt = performance.now(), intents = [], eventIds = [], chunks = []; let current = 0;
  const connector = native(store, f, binding, f.connectorSigner, () => generatedMaximum(variant, current));
  const operator = native(store, f, binding, f.operatorSigner);
  for (let i = 0; i < count; i++) {
    if (t.signal.aborted) throw t.signal.reason;
    if (performance.now() - retiredAt > 180_000) throw new Error('bounded 400-chain setup exceeded 180 seconds; no larger setup started');
    current = i; const intentId = maximum(variant, 0, i), target = maximum(variant, 1, i), reason = maximum(variant, 2, i), commandId = maximum(variant, 3, i);
    for (const value of [intentId, target, reason, commandId]) { assert.equal(Array.from(value).length, 128); if (variant === 'unicode') assert.equal(Buffer.byteLength(value), 256); }
    await admit(store, f, template, intentId, maximum(variant, 5, i), maximum(variant, 6, i), `scale:${variant}:${i}`);
    await connector.intent({ intentId, target, expiresAt: 60_100 });
    const expiresAt = i === count - 1 ? 900 : i < 99 ? 1000 + i : 4000 + i;
    const written = await operator.compensation({ intentId, kind: 'RESCHEDULED', commandId, reason, expiresAt });
    assert.equal(written.eventId, relayCommandRowId(intentId, commandId));
    intents.push(intentId); eventIds.push(written.eventId);
    if ((i + 1) % 25 === 0 || i + 1 === count) {
      const metric = { chains: i + 1, elapsedMs: performance.now() - retiredAt, events: store.state().events.length, historyBytes: statSync(f.local.historyFile).size, folderBytes: folderBytes(f.directory) };
      chunks.push(metric); t.diagnostic(`setup ${variant}: ${JSON.stringify(metric)}`); save(`${variant}-setup-progress.json`, { initialMs: retiredAt - start, chunks }); await turn();
    }
  }
  await store.flush();
  return { f, store, binding, intents, eventIds, chunks, elapsedMs: performance.now() - start };
}

function allPages(shared, now, list, expected) {
  const rows = [], pages = []; let after = null;
  do {
    const data = shared.inspectRelayLog({ now, list, pageAfter: after, pageSize: 256 }); const size = dimensions(data);
    assert.ok(size.bytes < 1_048_576); assert.ok(size.nodes < 65_536); pages.push({ count: data.page.length, next: data.pageNext, ...size });
    assert.ok(data.page.length > 0 || expected.length === 0); rows.push(...data.page); after = data.pageNext;
  } while (after !== null);
  assert.equal(new Set(rows.map(r => r.intentId)).size, rows.length); assert.deepEqual(rows.map(r => r.intentId), expected);
  assert.ok(rows.every((r, i) => i === 0 || rows[i - 1].intentPosition < r.intentPosition));
  return { pages, maxRecordBytes: Math.max(0, ...rows.map(r => Buffer.byteLength(JSON.stringify(r)))) };
}
function allOverdue(shared, now, expected) {
  const ids = []; let after = null, calls = 0;
  do { const data = shared.inspectRelayLog({ now, overdueAfter: after, pageSize: 1 }); ids.push(...data.overdue.map(r => r.intentId)); after = data.overdueNext; calls++; } while (after !== null);
  assert.equal(new Set(ids).size, ids.length); assert.deepEqual(ids, expected); return { calls, count: ids.length };
}

for (const variant of ['ascii', 'unicode']) test(`AT-024(a) exact400 ${variant}: real largest-field query, open/recovered bounds and scope`, { timeout: 240_000 }, async t => {
  const testStarted = performance.now(), built = await setup(t, variant, 400), { f, store, binding, intents, eventIds } = built;
  const shared = await f.openShared({ storageBinding: binding }), now = 2000, chosen = [...Array.from({ length: 63 }, (_, i) => i), 399], named = chosen.map(i => intents[i]), namedEvents = chosen.map(i => eventIds[i]);
  const violations = [], observations = { variant, setupElapsedMs: built.elapsedMs, chunkMetrics: built.chunks, eventIdQualification: 'declaration/admission/intent row IDs have128codepoints; operator IDs retain required derived72-character shape', phases: [] };
  const observe = list => {
    const before = performance.now(), result = shared.inspectRelayLog({ now, list, intents: named, eventIds: namedEvents, pageSize: 256 }); const size = dimensions(result); dataOnlyFrozen(result);
    assert.deepEqual(result.relays.map(r => r.intentId), named); assert.equal(result.events.length, 64); assert.ok(result.events.every(e => e.row?.type === 'RELAY_COMPENSATION_RECORDED' && e.row.kind === 'RESCHEDULED'));
    assert.deepEqual(result.events.map(e => e.eventId), namedEvents); assert.equal(result.admissions.length, 64); assert.equal(result.storage.retiredInSlot.length, 63);
    assert.equal(result.openCount, list === 'open' ? 400 : 0); assert.equal(result.recoveredCount, list === 'recovered' ? 400 : 0);
    assert.equal(result.overdueCount, list === 'open' ? 100 : 0); assert.equal(result.overdue.length, list === 'open' ? 64 : 0);
    if (list === 'open') assert.equal(result.overdue[0].intentId, intents[399], 'highest-position chain has the oldest deadline');
    const paging = allPages(shared, now, list, intents);
    if (result.page.length !== 256) violations.push(`${list}: requested256 page rows, observed${result.page.length}`);
    if (paging.maxRecordBytes > 2048) violations.push(`${list}: largest record${paging.maxRecordBytes}bytes exceeds2048`);
    if (size.bytes >= 1_048_576 || size.nodes >= 65_536) violations.push(`${list}: reply exceeds byte/node bound`);
    const phase = { list, relays: result.relays.length, overdue: result.overdue.length, page: result.page.length, events: result.events.length, ...size, ...paging, queryAndPagingMs: performance.now() - before, openCount: result.openCount, recoveredCount: result.recoveredCount };
    observations.phases.push(phase); save(`${variant}-${list}-reply.json`, result); t.diagnostic(`${variant} ${list}: ${JSON.stringify(phase)}`); return result;
  };
  try {
    observe('open'); observations.overduePaging = allOverdue(shared, now, [intents[399], ...intents.slice(0, 99)]);
    const beforeRecovery = new Map(store.state().relays), openBytes = readFileSync(f.local.historyFile); save(`${variant}-open-history.jsonl`, openBytes, true); observations.openHistorySha256 = fingerprint(openBytes);
    await f.owner.advanceStorageGeneration({ slot: binding.slot, storageId: binding.id, generationId: H(20_000), reason: 'scale recovery' });
    assert.deepEqual(store.state().relays, beforeRecovery, 'storage recovery changes only derived membership'); observe('recovered');
  } finally {
    const bytes = readFileSync(f.local.historyFile); observations.finalHistorySha256 = fingerprint(bytes); observations.historyBytes = bytes.length; observations.folderBytes = folderBytes(f.directory); observations.totalElapsedMs = performance.now() - testStarted; observations.violations = violations;
    save(`${variant}-final-history.jsonl`, bytes, true); save(`${variant}-observations.json`, observations);
  }
  assert.deepEqual(violations, [], 'literal AT024(a) page/record limits; observations retained even on failure');
});

test('AT-024(b,c) setup benchmark only:48 real mixed chains, no16000-scale claim', { timeout: 120_000 }, async t => {
  const start = performance.now(), f = await createRelayFixture(t), store = openHistoryStore(f.local.historyFile, { signer: loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile)), witness: false }); t.after(() => store.close());
  const connector = native(store, f, f.storageBinding, f.connectorSigner), operator = native(store, f, f.storageBinding, f.operatorSigner), recoveredBinding = { slot: 'benchmark-recovered', id: H(50_000) }; const phases = [];
  await f.owner.advanceStorageGeneration({ slot: recoveredBinding.slot, storageId: recoveredBinding.id, reason: 'mixed benchmark storage' });
  for (let i = 0; i < 48; i++) {
    if (t.signal.aborted || performance.now() - start > 90_000) throw new Error('bounded mixed setup benchmark stopped; no16000 setup started');
    const before = performance.now(); let seeded, kind;
    if (i < 45) seeded = await f.seedPending(`mixed-benchmark:${i}`);
    else {
      const shared = await f.openShared({ storageBinding: recoveredBinding }), operation = f.operation(`mixed-benchmark:${i}`);
      await shared.run(operation, f.adapter(), hooksWith(async (_c, relay) => { await relay.recordRelayIntent(f.intentInput(operation.intentId)); return { status: 'NOT_DISPATCHED', reason: 'RECOVERY_BENCHMARK' }; }));
      seeded = { shared, op: operation, intentId: operation.intentId };
    }
    if (i < 15) { kind = 'EXPIRED'; f.clock.set(f.state().relays.get(seeded.intentId).expiresAt); await connector.compensation({ intentId: seeded.intentId, kind, reason: 'benchmark' }); }
    else if (i < 30) { kind = 'ANCHORED+consumption'; await connector.result(f.resultInput(seeded.intentId)); const result = await seeded.shared.run(seeded.op, f.adapter(), hooksWith(() => ({ status: 'READY' }))); assert.equal(result.invocation?.status, 'SUBMITTED'); }
    else { kind = i < 45 ? 'open' : 'future-recovered'; if (i < 45) await operator.compensation({ intentId: seeded.intentId, kind: 'RESCHEDULED', commandId: `benchmark:${i}`, reason: 'benchmark', expiresAt: f.clock.now() + 120_000 }); }
    phases.push({ chain: i + 1, kind, elapsedMs: performance.now() - before }); await turn();
  }
  await f.owner.advanceStorageGeneration({ slot: recoveredBinding.slot, storageId: recoveredBinding.id, reason: 'mixed benchmark recovery' });
  const bytes = readFileSync(f.local.historyFile), data = { fixtureChains: 48, closedExpired: 15, anchoredWithRealConsumption: 15, open: 15, recoveredActually: 3, events: store.state().events.length, historyBytes: bytes.length, folderBytes: folderBytes(f.directory), elapsedMs: performance.now() - start, phases,
    qualification: 'Only48-chain setup benchmark at15:15:15:3 ratio; no16000 full-scale paging/oldest-deadline result is claimed.', historySha256: fingerprint(bytes) };
  save('mixed48-observations.json', data); save('mixed48-history.jsonl', bytes, true); t.diagnostic(`mixed48: ${JSON.stringify({ ...data, phases: undefined })}`);
  assert.equal(store.state().relays.size, 48); assert.equal(store.state().relayOpen.size, 15); assert.equal(store.state().relayRecovered.size, 3);
  const shared = await f.openShared(), closedId = [...store.state().relays.values()].find(r => r.status === 'EXPIRED').intentId;
  assert.equal(shared.inspectRelayLog({ now: f.clock.now(), intents: [closedId] }).relays[0].status, 'EXPIRED');
});
