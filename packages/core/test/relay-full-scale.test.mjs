// AT024(b,c): real format-2 signed histories, including actual consumption.
// The full test is expensive. Select the construction control by test name
// when checking preparation; selecting it does not execute the 16,000 case.
import test from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, createReadStream, mkdirSync, readdirSync, statSync, writeFileSync } from 'node:fs';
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

const FULL = Object.freeze({ expired: 5000, consumed: 5000, open: 5000, recovered: 1000, overdue: 200 });
const CONTROL = Object.freeze({ expired: 15, consumed: 15, open: 15, recovered: 3, overdue: 4 });
const CURSOR_CONTROL = Object.freeze({ expired: 2, consumed: 2, open: 257, recovered: 257, overdue: 65 });
const evidence = process.env.IRONTRELLIS_RELAY_SCALE_EVIDENCE_DIR;
const head = state => ({ hash: state.head.hash, position: state.head.position });
const label = (family, index) => `full-scale:${family}:${String(index).padStart(5, '0')}`;
function save(name, data) {
  if (evidence === undefined) return;
  mkdirSync(evidence, { recursive: true });
  writeFileSync(join(evidence, name), JSON.stringify(data, null, 2) + '\n');
}
function folderBytes(directory) {
  let bytes = 0;
  for (const item of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, item.name);
    if (item.isDirectory()) bytes += folderBytes(path);
    else if (item.isFile()) bytes += statSync(path).size;
  }
  return bytes;
}
async function fileHash(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}
function dimensions(data) {
  let nodes = 0;
  const visit = value => { nodes++; if (value !== null && typeof value === 'object') for (const child of Object.values(value)) visit(child); };
  visit(data);
  return { bytes: Buffer.byteLength(JSON.stringify(data)), nodes };
}
function checkedReply(shared, query, counts) {
  const reply = shared.inspectRelayLog(query), size = dimensions(reply);
  assert.equal(reply.openCount, counts.open);
  assert.equal(reply.recoveredCount, counts.recovered);
  assert.equal(reply.overdueCount, counts.overdue);
  assert.ok(size.bytes < 1_048_576, `reply has ${size.bytes} bytes`);
  assert.ok(size.nodes < 65_536, `reply has ${size.nodes} nodes`);
  return { reply, size };
}

// As in relay-log-scale.test.mjs, these are the real native writers with full
// validation. They sign ordinary rows and append through the real store; no
// replay state, indexes, storage records or event arrays are injected.
function native(store, f, signer) {
  const config = configuration({ ...f.local, ids: randomUUID });
  const session = store.state().runtimeSessions.get(signer.session);
  assert.ok(session);
  const writes = relayWrites(store, config, signer.session, session, signer.signHash, undefined, f.storageBinding);
  return {
    intent: input => withCompleteValidation(store, () => writes.intent(input)),
    result: input => withCompleteValidation(store, () => writes.result(input)),
    compensation: input => withCompleteValidation(store, () => writes.compensation(input, () => {})),
  };
}

// Reuse the shape of an actual ordinary admission, not its authorization.
// Each new declaration and admission is challenged and signed for its own
// intent/nonce, fresh head and current fixture clock, then validated on append.
async function admit(store, f, template, operation) {
  let state = store.state();
  const { declarationAuthorization, ...original } = template.declaration.data;
  const binding = { runtimeSessionId: declarationAuthorization.runtimeSessionId,
    credentialKeyId: declarationAuthorization.credentialKeyId, controlEpoch: declarationAuthorization.controlEpoch };
  const fields = { ...original, intentId: operation.intentId, nonce: `operation:${operation.intentId}` };
  // The ordinary shared runner checks this exact declaration identity when it
  // later resumes the actual ANCHORED chain and records its consumption.
  const id = `operation:${core.hashCanonical({ version: 'continuity-simulation-operation/1',
    domain: state.genesis.domain, session: binding.runtimeSessionId, epoch: binding.controlEpoch,
    key: binding.credentialKeyId, declaration: fields }, state.hashAlgorithm)}`;
  const declaration = { id, type: 'TRANSACTION_INTENT_DECLARED', timestamp: f.clock.now(), data: fields };
  const hash = core.intentDeclarationHash(state.genesis.domain, fields, head(state), binding, declaration);
  store.append({ ...declaration, data: { ...fields, declarationAuthorization: { ...binding, hash, signature: await f.local.signHash(hash) } } });
  state = store.state();
  const proof = template.admission.data.authorizationProof;
  const request = { ...proof.request, claimedAt: f.clock.now() };
  const admissionBinding = { ...binding, roleId: proof.roleId, roleTenureId: proof.roleTenureId,
    intentId: operation.intentId, nonce: fields.nonce };
  const challenge = core.createRuntimeAuthorizationChallenge({ domain: state.genesis.domain, request,
    evaluationTime: f.clock.now(), policyVersion: state.genesis.policyVersion, historyHead: state.head, binding: admissionBinding });
  const proposal = core.proposeIntentAdmissionState(state, { operationVersion: core.INTENT_ADMISSION_VERSION,
    expectedHistoryHead: state.head, admissionEventId: `admission:${operation.intentId}`,
    domain: state.genesis.domain, policyVersion: state.genesis.policyVersion, request, evaluationTime: f.clock.now(),
    binding: { ...admissionBinding, runtimeSignature: await f.local.signHash(core.hashRuntimeAuthorizationChallenge(challenge, state.hashAlgorithm)) } });
  assert.equal(proposal.status, 'PROPOSED', JSON.stringify(proposal));
  store.append(proposal.admissionEvent);
}

function pages(shared, now, list, expected, counts, name) {
  const ids = [], cursors = new Set(), observations = [];
  let after = null;
  do {
    const { reply, size } = checkedReply(shared, { now, list, pageAfter: after }, counts);
    const remaining = expected.length - ids.length;
    assert.equal(reply.page.length, Math.min(256, remaining), 'default page returns the full permitted row count');
    for (const row of reply.page) {
      assert.equal(row.storageRecovered, list === 'recovered');
      assert.equal(row.dispatchEvidence, false);
      assert.equal(row.status, 'PENDING');
    }
    ids.push(...reply.page.map(row => row.intentId));
    observations.push({ rows: reply.page.length, next: reply.pageNext, ...size });
    save(`${name}-${list}-page-${observations.length}.json`, reply);
    after = reply.pageNext;
    if (after !== null) { assert.ok(!cursors.has(after), 'page cursor advances'); cursors.add(after); }
    assert.ok(observations.length <= Math.ceil(expected.length / 256), 'no extra pages');
  } while (after !== null);
  assert.equal(new Set(ids).size, ids.length, 'each intent occurs exactly once');
  assert.deepEqual(ids, expected, 'all expected intents occur in intent-position order');
  assert.equal(observations.length, Math.ceil(expected.length / 256));
  return observations;
}
function overduePages(shared, now, expected, counts, highestPosition, name) {
  const ids = [], cursors = new Set(), observations = [];
  let after = null;
  do {
    const query = after === null ? { now } : { now, overdueAfter: after };
    const { reply, size } = checkedReply(shared, query, counts);
    assert.equal(reply.overdue.length, Math.min(64, expected.length - ids.length));
    if (after === null) assert.equal(reply.overdue[0].intentPosition, highestPosition, 'first no-cursor query finds the highest-position chain with the oldest deadline');
    for (let i = 0; i < reply.overdue.length; i++) {
      const row = reply.overdue[i];
      assert.equal(row.storageRecovered, false, 'recovered chains never appear overdue');
      assert.equal(row.status, 'PENDING');
      assert.ok(row.expiresAt <= now);
      if (i > 0) assert.ok(reply.overdue[i - 1].expiresAt < row.expiresAt ||
        reply.overdue[i - 1].expiresAt === row.expiresAt && reply.overdue[i - 1].intentPosition < row.intentPosition);
    }
    ids.push(...reply.overdue.map(row => row.intentId));
    observations.push({ rows: reply.overdue.length, next: reply.overdueNext, ...size });
    save(`${name}-overdue-page-${observations.length}.json`, reply);
    after = reply.overdueNext;
    if (after !== null) { const key = JSON.stringify(after); assert.ok(!cursors.has(key)); cursors.add(key); }
    assert.ok(observations.length <= Math.ceil(expected.length / 64), 'no extra overdue pages');
  } while (after !== null);
  assert.equal(new Set(ids).size, ids.length);
  assert.deepEqual(ids, expected, 'all overdue intents occur once in deadline/position order');
  assert.equal(observations.length, Math.ceil(expected.length / 64));
  return observations;
}

async function exercise(t, counts, name, budgetMs) {
  const started = performance.now(), f = await createRelayFixture(t);
  const first = await f.seedPending(label('expired', 0), { expiresAt: f.clock.now() + 1 });
  const events = f.events();
  const template = { declaration: events.find(e => e.type === 'TRANSACTION_INTENT_DECLARED'),
    admission: events.find(e => e.type === 'TRANSACTION_INTENT_ADMITTED') };
  assert.ok(template.declaration && template.admission);
  const store = openHistoryStore(f.local.historyFile, { signer: loadOwnerKeyFile(ownerKeyPathFor(f.local.historyFile)), witness: false });
  t.after(() => store.close());
  const connector = native(store, f, f.connectorSigner), operator = native(store, f, f.operatorSigner);
  const shared = first.shared, adapter = f.adapter();
  const groups = { expired: [], consumed: [], recovered: [], open: [] }, progress = [];
  const observations = { name, counts, qualification: 'Core native only; no Gateway retained requests, VM or packed scale claim', progress };
  const groupCounts = () => Object.fromEntries(Object.entries(groups).map(([kind, ids]) => [kind, ids.length]));
  let completed = 0;
  const total = counts.expired + counts.consumed + counts.recovered + counts.open;
  const checkpoint = async family => {
    completed++;
    if (t.signal.aborted) throw t.signal.reason;
    assert.ok(performance.now() - started < budgetMs, 'construction runtime budget exceeded');
    if (completed % 250 === 0 || completed === total || total < 250 && completed % 15 === 0) {
      const sample = { chains: completed, family, elapsedMs: performance.now() - started,
        groupCounts: groupCounts(),
        events: store.state().events.length, historyBytes: statSync(f.local.historyFile).size,
        folderBytes: folderBytes(f.directory), memory: process.memoryUsage() };
      progress.push(sample); save(`${name}-progress.json`, observations);
      t.diagnostic(`construction: ${JSON.stringify(sample)}`);
      await turn();
    }
  };
  const stage = value => {
    observations.currentStage = value;
    (observations.stages ??= []).push({ stage: value, elapsedMs: performance.now() - started });
  };
  const operationFor = (family, i) => ({ ...first.op, id: `operation:${label(family, i)}`, intentId: `intent:${label(family, i)}` });
  const pending = async (family, i, expiresAt) => {
    const operation = operationFor(family, i);
    await admit(store, f, template, operation);
    await connector.intent({ intentId: operation.intentId, target: 'target:full-scale', expiresAt });
    return operation;
  };
  try {
    // Expiry changes the fixture clock monotonically. Every EXPIRED row is
    // connector-signed at or after its own real intent deadline.
    stage('EXPIRED');
    for (let i = 0; i < counts.expired; i++) {
      const operation = i === 0 ? first.op : await pending('expired', i, f.clock.now() + 1);
      f.clock.advance(1);
      await connector.compensation({ intentId: operation.intentId, kind: 'EXPIRED', reason: 'full-scale expired' });
      groups.expired.push(operation.intentId);
      await checkpoint('EXPIRED');
    }
    stage('ANCHORED+consumption');
    for (let i = 0; i < counts.consumed; i++) {
      const operation = await pending('consumed', i, f.clock.now() + 60_000);
      const currentHead = head(store.state());
      await connector.result({ intentId: operation.intentId,
        reportDigest: core.commitTerms({ syntheticReportFor: operation.intentId, statementHead: currentHead }), statementHead: currentHead });
      const submitted = await shared.run(operation, adapter, hooksWith(() => ({ status: 'READY' })));
      assert.equal(submitted.invocation?.status, 'SUBMITTED', JSON.stringify(submitted));
      assert.ok(store.state().intentConsumptions.has(operation.intentId), 'actual actor-signed consumption was appended');
      groups.consumed.push(operation.intentId);
      await checkpoint('ANCHORED+consumption');
    }
    stage('future-recovered');
    for (let i = 0; i < counts.recovered; i++) {
      // Deliberately overdue by final query, so their exclusion cannot be
      // explained by a future deadline instead of storage recovery.
      const operation = await pending('recovered', i, f.clock.now() + 1);
      groups.recovered.push(operation.intentId);
      await checkpoint('future-recovered');
    }
    stage('storage-recovery');
    await f.owner.advanceStorageGeneration({ slot: f.storageBinding.slot, storageId: f.storageBinding.id,
      reason: 'full-scale actual storage recovery' });
    observations.recoveryPosition = store.state().head.position;
    const now = f.clock.now() + 1000;
    stage('open+RESCHEDULED');
    for (let i = 0; i < counts.open; i++) {
      const operation = await pending('open', i, now + 1000);
      // Every open chain is really rescheduled. The last/highest-position
      // intent has the oldest deadline; the others are moved later.
      const offset = i - (counts.open - counts.overdue);
      const expiresAt = offset < 0 ? now + 10_000 + i : now - 1 - offset;
      const commandId = label('reschedule', i);
      const written = await operator.compensation({ intentId: operation.intentId, kind: 'RESCHEDULED',
        commandId, reason: 'full-scale deadline ordering', expiresAt });
      assert.equal(written.eventId, relayCommandRowId(operation.intentId, commandId));
      groups.open.push(operation.intentId);
      await checkpoint('open+RESCHEDULED');
    }
    await store.flush();
    f.clock.set(now);
    observations.constructionMs = performance.now() - started;
    stage('validation+queries');
    const current = store.state();
    assert.equal(current.relays.size, total);
    assert.equal(current.intentAdmissions.size, total);
    assert.equal(current.intentConsumptions.size, counts.consumed);
    assert.equal(current.relayOpen.size, counts.open);
    assert.equal(current.relayRecovered.size, counts.recovered);
    const statuses = [...current.relays.values()].reduce((all, row) => {
      all[row.status] = (all[row.status] ?? 0) + 1;
      return all;
    }, {});
    assert.deepEqual(statuses, { EXPIRED: counts.expired, ANCHORED: counts.consumed, PENDING: counts.open + counts.recovered });
    const highestPosition = Math.max(...current.relays.values().map(row => row.intentPosition));
    assert.equal(current.relays.get(groups.open.at(-1)).intentPosition, highestPosition);
    const queryStarted = performance.now();
    observations.openPages = pages(shared, now, 'open', groups.open, counts, name);
    observations.recoveredPages = pages(shared, now, 'recovered', groups.recovered, counts, name);
    const expectedOverdue = groups.open.slice(-counts.overdue).reverse();
    observations.overduePages = overduePages(shared, now, expectedOverdue, counts, highestPosition, name);
    const closed = [groups.expired[0], groups.expired.at(-1), groups.consumed[0], groups.consumed.at(-1)];
    const { reply } = checkedReply(shared, { now, intents: closed }, counts);
    assert.deepEqual(reply.relays.map(row => row.intentId), closed);
    assert.deepEqual(reply.relays.map(row => row.status), ['EXPIRED', 'EXPIRED', 'ANCHORED', 'ANCHORED']);
    assert.deepEqual(reply.relays.map(row => row.dispatchEvidence), [false, false, true, true]);
    observations.closedLookup = reply.relays;
    save(`${name}-closed-lookup.json`, reply);
    observations.queryMs = performance.now() - queryStarted;
    stage('complete');
    observations.result = 'PASS';
  } catch (error) {
    observations.result = 'FAIL';
    observations.error = { name: error?.name, code: error?.code, message: error?.message, stack: error?.stack };
    throw error;
  } finally {
    // The body budget expires before node:test's timeout, leaving time for
    // this final retention before the fixture's registered cleanup runs.
    // A flush failure must still attempt to retain the already-written bytes.
    try { await store.flush(); }
    finally {
      const state = store.state();
      observations.events = state.events.length;
      observations.completedChains = completed;
      observations.groups = groups;
      observations.groupCounts = groupCounts();
      observations.actualCounts = { admissions: state.intentAdmissions.size, relays: state.relays.size,
        consumptions: state.intentConsumptions.size, open: state.relayOpen.size, recovered: state.relayRecovered.size };
      observations.historyBytes = statSync(f.local.historyFile).size;
      observations.folderBytes = folderBytes(f.directory);
      observations.historySha256 = await fileHash(f.local.historyFile);
      observations.elapsedMs = performance.now() - started;
      observations.memory = process.memoryUsage();
      save(`${name}-observations.json`, observations);
      if (evidence !== undefined) copyFileSync(f.local.historyFile, join(evidence, `${name}-history.jsonl`));
      t.diagnostic(`result: ${JSON.stringify({ ...observations, progress: undefined, groups: undefined, closedLookup: undefined })}`);
    }
  }
}

test('AT024(b,c) construction control:48 real mixed chains', { timeout: 120_000 }, t => exercise(t, CONTROL, 'control48', 90_000));
test('AT024(b,c) cursor construction control:518 real chains cross every cursor boundary', { timeout: 240_000 }, t => exercise(t, CURSOR_CONTROL, 'cursor518', 210_000));
test('AT024(b,c) full scale:16000 real signed chains', { timeout: 14_400_000, skip: process.env.IRONTRELLIS_TEST_FULL_SCALE === '1' ? false : 'runs in the CI job "core full scale (node 24 on ubuntu-latest)" (IRONTRELLIS_TEST_FULL_SCALE=1)' }, t => exercise(t, FULL, 'full16000', 14_300_000));
