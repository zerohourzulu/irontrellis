// Missing native AT100 clauses only. AT100(a)'s ordinary queue fields are
// credited to relay-ops-contract.test.mjs; this adds its four command refusals.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash, randomUUID } from 'node:crypto';
import * as core from '@ramex-labs/irontrellis';
import { configuration } from '../../core/dist/owner.js';
import { openHistoryStore } from '../../core/dist/store.js';
import { relayWrites } from '../../core/dist/session-writes.js';
import { withCompleteValidation } from '../../core/dist/h2-boundaries.js';
import { openRelayProducer, relayAdapter, hooksWith } from '../../core/test/support/relay-fixture.mjs';
import { relayStorageFixture, retainRelayOperation } from './support/relay-storage-fixture.mjs';
import { createGateway } from '../dist/gateway.js';
import { dispatchPaths } from '../dist/dispatch-files.js';

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const COMMANDS = ['cancel', 'hold', 'release', 'reschedule'];
const head = state => ({ hash: state.head.hash, position: state.head.position });
function treeBytes(directory) {
  let bytes = 0;
  for (const item of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, item.name);
    if (item.isDirectory()) bytes += treeBytes(path); else if (item.isFile()) bytes += statSync(path).size;
  }
  return bytes;
}
function nodes(value) { return 1 + (value !== null && typeof value === 'object' ? Object.values(value).reduce((n, child) => n + nodes(child), 0) : 0); }

async function fixture(t, id) {
  let f, originalConfig, evidence;
  const save = (name, value) => { if (evidence) { mkdirSync(evidence, { recursive: true }); writeFileSync(join(evidence, name), JSON.stringify(value, null, 2) + '\n'); } };
  const resources = [], ledger = { id, nativeOnly: true, commands: [], views: [], progress: [], snapshots: [] };
  t.after(async () => {
    try {
      if (f) {
        const state = f.state();
        ledger.final = { head: state.head, events: state.events.length, admissions: state.intentAdmissions.size,
          relays: state.relays.size, U: f.countCalls(), historyBytes: statSync(f.local.historyFile).size,
          configBytes: statSync(f.configFile).size, configNodes: nodes(JSON.parse(readFileSync(f.configFile, 'utf8'))),
          folderBytes: treeBytes(f.directory), memory: process.memoryUsage() };
        save(`${id}.json`, ledger);
        if (evidence) {
          copyFileSync(f.local.historyFile, join(evidence, `${id}.history.jsonl`));
          copyFileSync(f.configFile, join(evidence, `${id}.gateway-config.original`));
        }
        console.log(JSON.stringify({ id, ...ledger.final, commands: ledger.commands.map(c => ({ command: c.argv.find(x => x.startsWith('relay-')), exit: c.status, reason: c.answer?.reason, signs: c.signs })) }));
      }
    } finally {
      for (const resource of resources.reverse()) await resource.close();
      // Shared fixture cleanup reads gateway.json too. Restore only after the
      // actual CLI input and history have been retained, never before an oracle.
      if (f && originalConfig) writeFileSync(f.configFile, originalConfig, { mode: 0o600 });
    }
  });
  f = await relayStorageFixture(t, { label: id }); originalConfig = readFileSync(f.configFile);
  evidence = process.env.RELAY_QUEUE_BUDGET_EVIDENCE ?? join(f.directory, 'queue-budget-evidence');
  mkdirSync(evidence, { recursive: true });
  const config = JSON.parse(originalConfig), job = config.operations.find(j => j.name === 'create_incident_ticket');
  assert.ok(job);
  let now = Math.max(Date.now(), f.state().head.canonicalTime);
  f.local.now = () => now;
  const pair = core.generateKeyPair('ed25519', `key:${id}:operator`), agent = 'queue-operator', session = 'queue-operator:1';
  await f.owner.createAgent({ id: agent });
  const operatorExpiresAt = Date.now() + 30_000;
  await f.owner.admitRuntime({ agent, session, epoch: 1, key: pair.keyId, credential: pair.credential, expiresAt: operatorExpiresAt });
  const keyFile = join(f.directory, 'queue-operator.key'); writeFileSync(keyFile, pair.privateKey + '\n', { mode: 0o600 });
  const operator = { agent, session, pair, keyFile, signHash: core.signHashWith(pair), expiresAt: operatorExpiresAt };
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: session, reason: id });
  now = Math.max(now, Date.now(), f.state().head.canonicalTime);
  const sync = () => { now = Math.max(now, Date.now(), f.state().head.canonicalTime); };
  const configure = operations => writeFileSync(f.configFile, JSON.stringify({ ...config, operations }) + '\n', { mode: 0o600 });
  const configured = label => ({ ...job, name: `job_${label.replace(/[^A-Za-z0-9_]/g, '_')}`, businessKey: `relay-fixture:${label}` });
  const ops = (argv, expected = 0) => {
    const number = ledger.commands.length + 1, preload = join(f.directory, `clock-${number}.mjs`), counts = join(f.directory, `signs-${number}.json`);
    writeFileSync(preload, `import crypto from 'node:crypto';\nimport {writeFileSync} from 'node:fs';\nimport {syncBuiltinESMExports} from 'node:module';\nDate.now=()=>${now};\nlet signs=0;const original=crypto.sign;crypto.sign=(...args)=>{signs++;return original(...args)};syncBuiltinESMExports();\nprocess.on('exit',()=>writeFileSync(${JSON.stringify(counts)},JSON.stringify({signs})));\n`, { mode: 0o600 });
    const env = { ...process.env, NODE_DISABLE_COMPILE_CACHE: '1' }; delete env.NODE_COMPILE_CACHE;
    const child = spawnSync(process.execPath, ['--import', pathToFileURL(preload).href, OPS, ...argv], { encoding: 'utf8', timeout: 30_000, maxBuffer: 16_777_216, env });
    const record = { argv, status: child.status, signal: child.signal, stdout: child.stdout, stderr: child.stderr,
      ...(child.error ? { error: { code: child.error.code, message: child.error.message } } : {}),
      signs: existsSync(counts) ? JSON.parse(readFileSync(counts, 'utf8')).signs : null };
    try { record.answer = JSON.parse(child.stdout); } catch { /* Preserve original malformed output before asserting. */ }
    ledger.commands.push(record); save(`${id}-commands-progress.json`, ledger.commands);
    assert.equal(child.error, undefined, child.error?.message); assert.equal(child.signal, null);
    assert.equal(child.status, expected, child.stdout + child.stderr); assert.equal(child.stderr, '');
    assert.ok(record.answer); return record;
  };
  const queue = (...args) => { const read = ops(['relay-queue', '--config', f.configFile, ...args]); ledger.views.push(read.answer); return read; };
  const command = (name, expected = 2, location = ['--config', f.configFile], expiresAt = now + 7_200_000) => ops([`relay-${name}`, ...location,
    '--operation', ledger.intentId, '--command-id', `${id}:${name}:${ledger.commands.length}`,
    '--operator-session', operator.session, '--operator-key', operator.keyFile,
    ...(name === 'reschedule' ? ['--expires-at', new Date(expiresAt).toISOString()] : ['--reason', 'contract'])], expected);
  const observe = label => {
    const bytes = f.historyBytes(), currentHead = { ...f.state().head }, name = `${id}-${label}.history.jsonl`;
    writeFileSync(join(evidence, name), bytes);
    ledger.snapshots.push({ label, path: name, bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'), head: currentHead });
    return { bytes, head: currentHead };
  };
  const open = async () => {
    const gateway = await createGateway({ ...JSON.parse(readFileSync(f.configFile, 'utf8')), local: f.local, connectorSigner: f.connectorSigner,
      anchoring: f.anchoring, relay: { expiresAfterMs: 3_600_000 } }); resources.push(gateway); return gateway;
  };
  const producer = await openRelayProducer({ ...f, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  resources.push(producer);
  const seed = async (label = id, registered = true) => {
    const operation = retainRelayOperation(f, label); configure([configured(label)]); ledger.intentId = operation.intentId;
    if (registered) await producer.seedPending(operation, { expiresAt: now + 3_600_000 });
    else assert.equal((await producer.shared.run(operation, relayAdapter(), hooksWith(async () => ({ status: 'NOT_DISPATCHED', reason: 'UNREGISTERED_FIXTURE' })))).status, 'NOT_DISPATCHED');
    return operation;
  };
  const readonlyMatrix = (expectedCode, location) => {
    for (const name of COMMANDS) {
      const before = f.historyBytes(), read = command(name, 2, location);
      assert.equal(read.answer.status, 'REFUSED'); assert.equal(read.answer.written, false);
      if (expectedCode) assert.equal(read.answer.reason, expectedCode);
      assert.equal(read.signs, 0); assert.deepEqual(f.historyBytes(), before);
    }
  };
  const remedy = async (note, names = []) => {
    const cli = queue().answer.rows[0], gateway = await open(), live = gateway.relayQueue().rows[0];
    for (const row of [cli, live]) { assert.equal(row.remedyNote, note); assert.deepEqual(row.remedies.map(r => r.name), names); }
    return cli;
  };
  const native = signer => {
    const store = openHistoryStore(f.local.historyFile, { signer: core.loadOwnerKeyFile(core.ownerKeyPathFor(f.local.historyFile)), witness: false }); resources.push(store);
    const config = configuration({ ...f.local, ids: randomUUID });
    const writes = relayWrites(store, config, signer.session, store.state().runtimeSessions.get(signer.session), signer.signHash, undefined, f.binding());
    return { store, intent: input => withCompleteValidation(store, () => writes.intent(input)),
      compensation: input => withCompleteValidation(store, () => writes.compensation(input, (intentId, facts) => {
        assert.equal(f.hostDispatchNotStarted(intentId, facts), true);
      })) };
  };
  return { f, ledger, operator, producer, seed, configure, configured, ops, queue, command, open, remedy, readonlyMatrix, native, save, observe,
    now: () => now, setNow(value) { assert.ok(value >= now); now = value; }, sync };
}

function noWrite(c, label, name, expectedStatus, reason, expiresAt) {
  const before = c.observe(`${label}-before`), read = c.command(name, expectedStatus === 'UNCHANGED' ? 0 : 2, undefined, expiresAt);
  const after = c.observe(`${label}-after`);
  assert.equal(read.answer.status, expectedStatus); assert.equal(read.answer.written, false);
  if (reason !== undefined) assert.equal(read.answer.reason, reason);
  assert.equal(read.signs, 0); assert.deepEqual(after.bytes, before.bytes); assert.deepEqual(after.head, before.head);
  assert.equal(c.f.countCalls(), 0);
  return read;
}

test('AT100(a) missing command cells: history-only operands cannot write', async t => {
  const c = await fixture(t, 'AT100-a'); await c.seed();
  // Same accepted presence-file convention as the credited ordinary (a) view.
  writeFileSync(dispatchPaths(c.f.config.storage, c.ledger.intentId).attempt, '{}\n', { mode: 0o600, flag: 'wx' });
  c.readonlyMatrix('USAGE', ['--history', c.f.local.historyFile]);
});
for (const state of ['no-operator', 'fenced', 'expired']) {
  test(`AT100(b,c): ${state} queue note with all four command refusals`, async t => {
    const c = await fixture(t, `AT100-${state}`); await c.seed();
    if (state === 'no-operator') await c.f.owner.setRelayPolicy({ connectorSession: c.f.connectorSigner.session, operatorSession: null, reason: 'no-operator' });
    if (state === 'fenced') await c.f.owner.advanceEpoch({ agent: c.operator.agent, from: 1, to: 2 });
    c.sync(); if (state === 'expired') c.setNow(c.operator.expiresAt + 1);
    await c.remedy(state === 'no-operator' ? 'RELAY_OPERATOR_SIGNER_REQUIRED' : 'RELAY_OPERATOR_UNUSABLE');
    c.readonlyMatrix(state === 'no-operator' ? 'RELAY_OPERATOR_SIGNER_REQUIRED' : undefined);
  });
}
test('AT100(g): foreign configured storage has no remedies and all commands refuse mismatch', async t => {
  const c = await fixture(t, 'AT100-g'); await c.seed();
  const config = c.f.config; writeFileSync(c.f.configFile, JSON.stringify({ ...config, storageId: '0x' + 'ef'.repeat(32) }) + '\n', { mode: 0o600 });
  const row = c.queue().answer.rows[0]; assert.equal(row.storageState, 'OTHER'); assert.equal(row.remedyNote, 'STORAGE_OTHER'); assert.deepEqual(row.remedies, []);
  c.readonlyMatrix('RELAY_STORAGE_MISMATCH');
});

for (const held of [false, true]) {
  test(`AT100(d): real seq250 ${held ? 'held' : 'pending'} chain exposes cancel only`, { timeout: 120_000 }, async t => {
    const c = await fixture(t, `AT100-d-${held ? 'held' : 'pending'}`); await c.seed();
    const writer = c.native(c.operator);
    for (let seq = 1; seq <= 250; seq++) {
      const kind = held && seq === 1 ? 'RESCHEDULED' : (held ? seq % 2 === 0 : seq % 2 === 1) ? 'HELD' : 'RELEASED';
      await writer.compensation({ intentId: c.ledger.intentId, kind, commandId: `fill:${seq}`, reason: 'contract',
        ...(kind === 'RESCHEDULED' ? { expiresAt: c.now() + 7_200_000 } : {}) });
    }
    const chain = c.f.state().relays.get(c.ledger.intentId); assert.equal(chain.seq, 250); assert.equal(chain.held, held);
    await c.remedy('RELAY_CHAIN_FULL', ['cancel']);
    // E14: the capacity restriction governs writes. A valid same-deadline
    // request is a no-op, including a fresh command id on a full held chain.
    noWrite(c, 'full-same', 'reschedule', 'UNCHANGED', undefined, chain.expiresAt);
    noWrite(c, 'full-different', 'reschedule', 'REFUSED', 'RELAY_CHAIN_FULL', c.now() + 10_800_000);
    for (const [label, expiresAt] of [['too-soon', c.now() + 999], ['too-late', c.now() + 2_592_000_001]]) {
      noWrite(c, label, 'reschedule', 'REFUSED', 'RELAY_DEADLINE_INVALID', expiresAt);
    }
    for (const name of ['hold', 'release']) noWrite(c, `full-${name}`, name, 'REFUSED',
      (held && name === 'hold') || (!held && name === 'release') ? 'RELAY_HOLD_STATE' : 'RELAY_CHAIN_FULL');
    const queue = c.queue().answer.rows[0]; assert.deepEqual(queue.remedies.map(r => r.name), ['cancel']);
    assert.equal(queue.remedyNote, 'RELAY_CHAIN_FULL'); assert.equal(c.f.state().relays.get(c.ledger.intentId).seq, 250);
    const beforeCancel = c.observe('cancel-before'), rowsBefore = c.f.state().events.length;
    const cancel = c.command('cancel', 0); assert.equal(cancel.answer.status, 'RECORDED'); assert.equal(cancel.answer.written, true);
    const afterCancel = c.observe('cancel-after'); assert.equal(cancel.signs, 1);
    assert.ok(afterCancel.bytes.subarray(0, beforeCancel.bytes.length).equals(beforeCancel.bytes));
    assert.equal(c.f.state().events.length, rowsBefore + 1); assert.equal(afterCancel.head.position, beforeCancel.head.position + 1);
    assert.equal(c.f.state().events.at(-1).id, cancel.answer.eventId);
    assert.equal(c.f.state().relays.get(c.ledger.intentId).status, 'CANCELLED');
    assert.equal(c.f.state().relays.get(c.ledger.intentId).seq, 251);
    assert.equal(c.f.countCalls(), 0);
  });
}

test('AT100 E14: non-full same deadline is unchanged and a different deadline writes once', async t => {
  const c = await fixture(t, 'AT100-e14-non-full'); await c.seed();
  const chain = c.f.state().relays.get(c.ledger.intentId); assert.equal(chain.seq, 0);
  noWrite(c, 'non-full-same', 'reschedule', 'UNCHANGED', undefined, chain.expiresAt);
  const before = c.observe('non-full-different-before'), rowsBefore = c.f.state().events.length;
  const expiresAt = c.now() + 10_800_000, changed = c.command('reschedule', 0, undefined, expiresAt);
  const after = c.observe('non-full-different-after'), state = c.f.state(), updated = state.relays.get(c.ledger.intentId);
  assert.equal(changed.answer.status, 'RECORDED'); assert.equal(changed.answer.written, true); assert.equal(changed.signs, 1);
  assert.ok(after.bytes.subarray(0, before.bytes.length).equals(before.bytes));
  assert.equal(state.events.length, rowsBefore + 1); assert.equal(after.head.position, before.head.position + 1);
  assert.equal(state.events.at(-1).id, changed.answer.eventId); assert.equal(updated.seq, 1); assert.equal(updated.expiresAt, expiresAt);
  assert.equal(c.f.countCalls(), 0);
});

// Copy an ordinary admission's shape, never its authorization: every new
// operation has its own retained request, declaration challenge, actor runtime
// signature, authorization proof and real validated append.
async function admit(store, c, template, operation) {
  let state = store.state();
  const { declarationAuthorization, ...original } = template.declaration.data;
  const binding = { runtimeSessionId: declarationAuthorization.runtimeSessionId,
    credentialKeyId: declarationAuthorization.credentialKeyId, controlEpoch: declarationAuthorization.controlEpoch };
  const fields = { ...original, intentId: operation.intentId, nonce: `operation:${operation.intentId}`, termsCommitment: operation.termsCommitment };
  const id = `operation:${core.hashCanonical({ version: 'continuity-simulation-operation/1', domain: state.genesis.domain,
    session: binding.runtimeSessionId, epoch: binding.controlEpoch, key: binding.credentialKeyId, declaration: fields }, state.hashAlgorithm)}`;
  const declaration = { id, type: 'TRANSACTION_INTENT_DECLARED', timestamp: c.now(), data: fields };
  const hash = core.intentDeclarationHash(state.genesis.domain, fields, head(state), binding, declaration);
  store.append({ ...declaration, data: { ...fields, declarationAuthorization: { ...binding, hash, signature: await c.f.local.signHash(hash) } } });
  state = store.state();
  const proof = template.admission.data.authorizationProof, request = { ...proof.request, claimedAt: c.now(), termsCommitment: operation.termsCommitment };
  const admissionBinding = { ...binding, roleId: proof.roleId, roleTenureId: proof.roleTenureId, intentId: operation.intentId, nonce: fields.nonce };
  const challenge = core.createRuntimeAuthorizationChallenge({ domain: state.genesis.domain, request, evaluationTime: c.now(),
    policyVersion: state.genesis.policyVersion, historyHead: state.head, binding: admissionBinding });
  const proposal = core.proposeIntentAdmissionState(state, { operationVersion: core.INTENT_ADMISSION_VERSION,
    expectedHistoryHead: state.head, admissionEventId: `admission:${operation.intentId}`, domain: state.genesis.domain,
    policyVersion: state.genesis.policyVersion, request, evaluationTime: c.now(),
    binding: { ...admissionBinding, runtimeSignature: await c.f.local.signHash(core.hashRuntimeAuthorizationChallenge(challenge, state.hashAlgorithm)) } });
  assert.equal(proposal.status, 'PROPOSED', JSON.stringify(proposal)); store.append(proposal.admissionEvent);
}
function withoutTimes(text) {
  JSON.parse(text); // Validate JSON; retain all other original whitespace/bytes.
  return text.replace(/("(?:now|remainingMs)"\s*:\s*)(?:0|[1-9][0-9]*|null)(?=\s*[,}])/g, '$1"<IGNORED_TIME>"');
}
async function budget(t, id, openCount, unregisteredCount, full) {
  const started = performance.now(), c = await fixture(t, id), deadline = started + 600_000;
  const labels = Array.from({ length: openCount + unregisteredCount }, (_, i) => `${id}:${String(i).padStart(4, '0')}`);
  const first = await c.seed(labels[0], openCount > 0), state = c.f.state();
  const template = { declaration: state.events.find(e => e.type === 'TRANSACTION_INTENT_DECLARED'), admission: state.events.find(e => e.type === 'TRANSACTION_INTENT_ADMITTED') };
  assert.ok(template.declaration && template.admission);
  const writer = c.native(c.f.connectorSigner), ids = [first.intentId], positions = openCount > 0 ? [state.relays.get(first.intentId).intentPosition] : [];
  for (let i = 1; i < labels.length; i++) {
    assert.ok(performance.now() < deadline, 'ten-minute construction budget');
    const operation = retainRelayOperation(c.f, labels[i]); ids.push(operation.intentId);
    await admit(writer.store, c, template, operation);
    if (i < openCount) { await writer.intent({ intentId: operation.intentId, target: `anchor:${c.f.manifest.chain.id}`, expiresAt: c.now() + 3_600_000 }); positions.push(writer.store.state().relays.get(operation.intentId).intentPosition); }
    if (i % 100 === 0 || i === labels.length - 1) {
      const progress = { operations: i + 1, elapsedMs: performance.now() - started, events: writer.store.state().events.length,
        historyBytes: statSync(c.f.local.historyFile).size, memory: process.memoryUsage() };
      c.ledger.progress.push(progress); c.save(`${id}-progress.json`, c.ledger.progress); t.diagnostic(JSON.stringify(progress));
      await new Promise(resolve => setImmediate(resolve));
    }
  }
  const unregistered = ids.slice(openCount), openIds = ids.slice(0, openCount);
  // Intentionally complete ordinary jobs, not smaller businessKey-only objects.
  // These are CLI metadata inputs, not >32 live embedded Gateway jobs.
  c.configure([...labels.slice(openCount), ...labels.slice(0, openCount)].map(c.configured));
  c.ledger.expected = { openIds, unregistered, positions, configOrder: [...unregistered, ...openIds], configBytes: statSync(c.f.configFile).size,
    configNodes: nodes(JSON.parse(readFileSync(c.f.configFile, 'utf8'))), constructionMs: performance.now() - started };
  c.save(`${id}-construction.json`, c.ledger.expected);
  const before = c.f.historyBytes(), one = c.queue(), two = one.answer.next === null ? undefined : c.queue('--after', one.answer.next);
  const expectedFirst = Math.min(1024, ids.length), expectedSecond = ids.length - expectedFirst;
  assert.equal(one.answer.rows.length, expectedFirst); assert.equal(one.answer.truncated, expectedSecond > 0);
  assert.deepEqual(one.answer.counts, { open: openCount, overdue: 0, unregistered: unregisteredCount, storageRecovered: 0 });
  assert.deepEqual(one.answer.rows.map(r => r.intentId), [...unregistered, ...openIds].slice(0, expectedFirst));
  if (full) {
    assert.ok(two); assert.equal(two.answer.rows.length, expectedSecond); assert.equal(two.answer.truncated, false); assert.equal(two.answer.next, null);
    assert.deepEqual(two.answer.counts, one.answer.counts);
    assert.deepEqual(two.answer.rows.map(r => r.intentId), [...unregistered, ...openIds].slice(expectedFirst));
    assert.equal(one.answer.next, openCount === 0 ? 'u:1024' : `o:${positions[1020]}`);
    const all = [...one.answer.rows, ...two.answer.rows].map(r => r.intentId);
    assert.equal(new Set(all).size, ids.length); assert.deepEqual(all, [...unregistered, ...openIds]);
    if (openCount > 0) {
      const againOne = c.queue(), againTwo = c.queue('--after', againOne.answer.next);
      assert.equal(withoutTimes(againOne.stdout), withoutTimes(one.stdout)); assert.equal(withoutTimes(againTwo.stdout), withoutTimes(two.stdout));
      for (const row of [...one.answer.rows, ...two.answer.rows]) for (const remedy of row.remedies) assert.match(remedy.command, /--command-id <new-id>/);
    }
  } else assert.equal(one.answer.next, null);
  assert.deepEqual(c.f.historyBytes(), before); assert.equal(c.f.countCalls(), 0);
}
test('AT100 same-builder control: 16 real open plus 3 unregistered', { timeout: 60_000 }, t => budget(t, 'AT100-control', 16, 3, false));
test('AT100(e) native: 1030 open plus 3 unregistered CLI pages share one 1024 budget', { timeout: 610_000 }, t => budget(t, 'AT100-e', 1030, 3, true));
test('AT100(f) native: 1030 admitted-unregistered CLI operations paginate as 1024 and 6', { timeout: 610_000 }, t => budget(t, 'AT100-f', 0, 1030, true));
