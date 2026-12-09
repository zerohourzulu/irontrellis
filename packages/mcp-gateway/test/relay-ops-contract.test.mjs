// Native r4 operator/metadata contracts. Synthetic reports and planted attempt
// files qualify these views; they do not qualify a VM, provider, or crash/send race.
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { chmodSync, existsSync, readFileSync, readdirSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { RELAY_CODES, openRelayOperator } from '@ramex-labs/irontrellis/adapter';
import { generateKeyPair, IronTrellisError } from '@ramex-labs/irontrellis';
import { acquireHostLease, LOCK_FILE } from '../dist/operations.js';
import { readGatewayConfig } from '../dist/config.js';
import { dispatchPaths } from '../dist/dispatch-files.js';
import { relayLiveReasons } from '../dist/outbox-relay.js';
import { relayStorageFixture, relayTitle, retainRelayOperation } from './support/relay-storage-fixture.mjs';
import { deferred, openRelayProducer, relayAdapter, hooksWith } from '../../core/test/support/relay-fixture.mjs';
import { POST_APPEND, h2Trace } from '../../core/test/support/seams-live.mjs';
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";

const OPS = fileURLToPath(new URL('../dist/ops-cli.js', import.meta.url));
const STATES = ['pending', 'overdue', 'pending-held', 'anchored', 'anchored-held', 'attempt', 'expired', 'cancelled'];
const REASONS = ['WAITING_ANCHOR', 'DEADLINE_PASSED', 'HELD', 'ANCHORED_NOT_STARTED', 'HELD', 'DISPATCH_STARTED'];
const NAMES = [['cancel', 'hold', 'reschedule'], ['cancel', 'hold', 'reschedule'], ['release', 'cancel', 'reschedule'],
  ['cancel', 'hold'], ['release', 'cancel'], []];
let childNumber = 0;
function runCli(f, args, expected = 0, countSigns = false) {
  const preload = join(f.directory, `ops-clock-${++childNumber}.mjs`);
  const signLog = join(f.directory, `ops-signs-${childNumber}.json`);
  const signerCounter = countSigns ? `
import crypto from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
let signs = 0; const original = crypto.sign;
crypto.sign = (...args) => { signs++; return original(...args); };
syncBuiltinESMExports();
process.on('exit', () => writeFileSync(${JSON.stringify(signLog)}, JSON.stringify({ signs })));
` : '';
  writeFileSync(preload, `Date.now = () => ${f.now()};\n${signerCounter}`, { mode: 0o600 });
  const child = spawnSync(process.execPath, ['--import', pathToFileURL(preload).href, OPS, ...args], { encoding: 'utf8', timeout: 20_000 });
  f.lastChild = { args, status: child.status, signal: child.signal, stdout: child.stdout, stderr: child.stderr };
  assert.equal(child.error, undefined, String(child.error)); assert.equal(child.signal, null, child.stderr);
  assert.equal(child.status, expected, child.stdout + child.stderr); assert.equal(child.stderr, '');
  if (countSigns) f.lastSigns = JSON.parse(readFileSync(signLog, 'utf8')).signs;
  return JSON.parse(child.stdout.trim());
}
function args(f, command, extra = {}) {
  return [`relay-${command}`, '--config', f.configFile, '--operation', f.id, '--command-id', `contract:${++childNumber}`,
    '--operator-session', extra.session ?? f.operator.session, '--operator-key', extra.key ?? f.operator.keyFile,
    ...(command === 'reschedule' ? ['--expires-at', extra.deadline ?? new Date(f.now() + 3_600_000).toISOString()] : ['--reason', 'ops:contract'])];
}
function queueCli(f, ...more) { return runCli(f, ['relay-queue', '--config', f.configFile, ...more]); }
function explain(result) { assert.ok(result.message); assert.ok(result.nextStep); }
function assertRowFields(row) {
  assert.deepEqual(Object.keys(row).sort(), ['intentId', 'status', 'held', 'reasonCode', 'reason', 'nextStep', 'target',
    'expiresAt', 'remainingMs', 'seq', 'lastRecordPosition', 'lastEventId', 'admissionPosition', 'storageId',
    'storageState', 'attemptPresent', 'liveReason', 'liveReasonAt', 'remedies', 'remedyNote'].sort());
  assert.equal(typeof row.intentId, 'string'); assert.equal(typeof row.admissionPosition, 'number');
  assert.equal(typeof row.reason, 'string'); assert.ok(row.reason); assert.ok(row.nextStep);
  assert.equal(row.liveReason, null); assert.equal(row.liveReasonAt, null);
}
async function fixture(t, requested = 'pending') {
  const f = await relayStorageFixture(t, { label: 'ops-contract' }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'ops-contract' });
  const states = requested === 'all' ? STATES : [requested];
  const config = readGatewayConfig(f.configFile), ticket = config.operations.find(job => job.name === 'create_incident_ticket');
  assert.ok(ticket);
  const labels = states.map((state, index) => `ops-contract:${state}:${index}`);
  const operations = labels.map(label => retainRelayOperation(f, label));
  writeFileSync(f.configFile, JSON.stringify({ ...config, operations: labels.map((label, index) => ({
    ...ticket, name: `contract_${index}`, businessKey: `relay-fixture:${label}`,
  })) }) + '\n', { mode: 0o600 });
  let now = Math.max(Date.now(), f.state().head.canonicalTime);
  f.local.now = () => now;
  const producer = await openRelayProducer({ ...f, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  let handle;
  try {
    for (let i = 0; i < states.length; i++) {
      const state = states[i], operation = operations[i];
      if (state === 'never') continue;
      if (state === 'unregistered') {
        const result = await producer.shared.run(operation, relayAdapter(), hooksWith(async () => ({ status: 'NOT_DISPATCHED', reason: 'CONTRACT_UNREGISTERED' })));
        assert.equal(result.status, 'NOT_DISPATCHED'); continue;
      }
      await producer.seedPending(operation, { target: `anchor:${f.manifest.chain.id}`,
        expiresAt: now + (state === 'overdue' || state === 'expired' ? 1 : 60_000) });
      if (['anchored', 'anchored-held', 'attempt'].includes(state)) await producer.anchorPending(operation);
    }
    now += 2;
    handle = await openRelayOperator({ ...f.local, session: operator.session, credential: operator.pair.credential,
      signHash: operator.signHash, storageBinding: f.binding() }, { dispatchNotStarted: f.hostDispatchNotStarted });
    for (let i = 0; i < states.length; i++) {
      const state = states[i], intentId = operations[i].intentId;
      if (state.endsWith('-held')) await handle.record({ intentId, kind: 'HELD', commandId: `seed:${i}:hold`, reason: 'contract' });
      if (state === 'cancelled') await handle.record({ intentId, kind: 'CANCELLED', commandId: `seed:${i}:cancel`, reason: 'contract' });
      if (state === 'expired') await producer.shared.recording().connector.recordRelayExpired({ intentId });
      if (state === 'attempt') writeFileSync(dispatchPaths(config.storage, intentId).attempt, '{}\n', { flag: 'wx', mode: 0o600 });
    }
  } finally { await handle?.close(); await producer.close(); }
  return { ...f, operator, id: operations[0].intentId, operations, states, now: () => now, setNow: value => { now = value; } };
}
async function realOverdue(t) {
  const f = await relayStorageFixture(t, { label: 'ops-real-overdue' }), operator = await f.installOperator();
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: operator.session, reason: 'ops-contract' });
  let now = Math.max(Date.now(), f.state().head.canonicalTime); f.local.now = () => now;
  const gateway = await f.open({ relay: { expiresAfterMs: 1000 } });
  assert.equal((await gateway.run('create_incident_ticket', relayTitle)).reason, 'DELAYED');
  now = f.state().relays.get(f.operationId).expiresAt + 1;
  return { ...f, gateway, operator, id: f.operationId, now: () => now };
}

test('AT-073/090 native: six signed open states, two closed states, every queue field, rebuild and spawned metadata agree', async t => {
  const f = await fixture(t, 'all'), before = f.historyBytes(), ids = f.operations.map(op => op.intentId);
  const result = queueCli(f);
  assert.equal(result.health, 'OK'); assert.equal(result.storage.state, 'CURRENT');
  assert.deepEqual(result.counts, { open: 6, overdue: 1, unregistered: 0, storageRecovered: 0 });
  assert.equal(result.recoveredNote, null); assert.equal(result.truncated, false); assert.equal(result.next, null);
  assert.deepEqual(result.rows.map(row => row.intentId), ids.slice(0, 6));
  assert.deepEqual(result.rows.map(row => row.reasonCode), REASONS);
  for (let i = 0; i < result.rows.length; i++) {
    const row = result.rows[i], record = f.state().relays.get(row.intentId); assertRowFields(row);
    assert.equal(row.storageState, 'CURRENT'); assert.equal(row.storageId, f.config.storageId);
    assert.equal(row.attemptPresent, i === 5); assert.equal(row.remedyNote, null);
    assert.deepEqual(row.remedies.map(remedy => remedy.name), NAMES[i]);
    for (const remedy of row.remedies) assert.match(remedy.command, /--command-id <new-id>/);
    assert.equal(row.seq, record.seq); assert.equal(row.lastEventId, record.lastEventId);
    assert.equal(row.lastRecordPosition, record.lastPosition); assert.equal(row.admissionPosition, record.anchoredPosition);
    assert.equal(row.expiresAt, record.expiresAt); assert.equal(row.target, record.target);
    assert.equal(row.status, record.status); assert.equal(row.held, record.held);
    assert.equal(row.remainingMs, record.status === 'PENDING' ? Math.max(0, record.expiresAt - f.now()) : null);
  }
  const history = runCli(f, ['relay-queue', '--history', f.local.historyFile]);
  assert.equal(history.storage.state, 'NONE'); assert.equal(history.counts.unregistered, null);
  assert.deepEqual(history.rows.map(row => row.intentId), ids.slice(0, 6));
  for (const row of history.rows) {
    assert.equal(row.storageState, 'UNKNOWN'); assert.equal(row.attemptPresent, null);
    assert.deepEqual(row.remedies, []); assert.equal(row.remedyNote, 'ATTEMPT_UNKNOWN');
  }
  for (const [index, reason] of [[6, 'ANCHOR_EXPIRED'], [7, 'CANCELLED']]) {
    const closed = queueCli(f, '--operation', ids[index]);
    assert.equal(closed.rows[0].reasonCode, reason); assert.deepEqual(closed.rows[0].remedies, []);
  }
  const unknown = runCli(f, ['relay-queue', '--config', f.configFile, '--operation', 'unknown'], 2);
  assert.equal(unknown.reason, 'RELAY_UNKNOWN_INTENT');
  // Queue-only handles deliberately do not run the relay-enabled open-time
  // sweep: the overdue PENDING row is part of this metadata fixture.
  const first = await f.open({ relay: undefined });
  assert.deepEqual(first.relayQueue().rows, result.rows); await first.close();
  const second = await f.open({ relay: undefined });
  assert.deepEqual(second.relayQueue().rows, result.rows); await second.close();
  assert.deepEqual(queueCli(f).rows, result.rows); assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
});

test('metadata/config native: queue and operator load only the explicit operator key; relay JSON is closed and bounded', async t => {
  const f = await fixture(t), original = JSON.parse(readFileSync(f.configFile, 'utf8'));
  const metadata = { ...original, keyFile: join(f.directory, 'actor-key-does-not-exist'),
    connector: { ...original.connector, keyFile: join(f.directory, 'connector-key-does-not-exist') }, relay: {} };
  writeFileSync(f.configFile, JSON.stringify(metadata), { mode: 0o600 });
  assert.deepEqual(readGatewayConfig(f.configFile).relay, {});
  assert.equal(queueCli(f).rows[0].intentId, f.id);
  assert.equal(runCli(f, args(f, 'hold')).status, 'RECORDED');
  for (const relay of [{ expiresAfterMs: 1000 }, { expiresAfterMs: 2_592_000_000 }]) {
    writeFileSync(f.configFile, JSON.stringify({ ...metadata, relay })); assert.deepEqual(readGatewayConfig(f.configFile).relay, relay);
  }
  for (const relay of [{ expiresAfterMs: 999 }, { expiresAfterMs: 2_592_000_001 }, { expiresAfterMs: 1000.5 }, { expiresAfterMs: '1000' }, { unknown: true }]) {
    writeFileSync(f.configFile, JSON.stringify({ ...metadata, relay })); assert.throws(() => readGatewayConfig(f.configFile), error => error.code === 'INVALID_INPUT');
  }
  writeFileSync(f.configFile, JSON.stringify({ ...metadata, anchoring: { module: 'untrusted' } }));
  assert.throws(() => readGatewayConfig(f.configFile), error => error.code === 'INVALID_INPUT');
  writeFileSync(f.configFile, JSON.stringify(original));
});

test('AT-075/079 native: actual unregistered admission has config-only row, no remedy, and becomes a normal chain on resume', async t => {
  const f = await fixture(t, 'unregistered'), before = f.historyBytes();
  const configured = queueCli(f), history = runCli(f, ['relay-queue', '--history', f.local.historyFile]);
  assert.equal(configured.rows.length, 1); assert.equal(configured.rows[0].status, 'UNREGISTERED');
  assert.equal(configured.rows[0].reasonCode, 'WAIT_NOT_REGISTERED'); assert.deepEqual(configured.rows[0].remedies, []);
  assert.equal(configured.counts.unregistered, 1); assert.ok(configured.rows[0].nextStep);
  assert.deepEqual(history.rows, []); assert.equal(history.counts.unregistered, null);
  const refused = runCli(f, args(f, 'cancel'), 2); assert.equal(refused.reason, 'RELAY_UNKNOWN_INTENT'); explain(refused);
  assert.deepEqual(f.historyBytes(), before);
  const producer = await openRelayProducer({ ...f, storageBinding: f.binding(), relayDispatchNotStarted: f.hostDispatchNotStarted });
  try { await producer.seedPending(f.operations[0], { expiresAt: f.now() + 60_000 }); } finally { await producer.close(); }
  assert.equal(queueCli(f).rows[0].status, 'PENDING'); assert.equal(f.countCalls(), 0);
});

test('AT-075 native recovery variant: an actual gateway admission stops being UNREGISTERED after recovery', async t => {
  const f = await relayStorageFixture(t, { label: 'ops-unregistered-recovery' });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'ops-contract' });
  const initial = await f.open({ relay: undefined });
  assert.equal((await initial.run('create_incident_ticket', relayTitle)).reason, 'DELAYED'); await initial.close();
  const context = { ...f, now: () => Date.now() };
  assert.equal(queueCli(context).rows[0].status, 'UNREGISTERED'); assert.equal(f.state().relays.has(f.operationId), false);
  await f.recover(); const before = f.historyBytes();
  const queue = queueCli(context); assert.deepEqual(queue.rows, []); assert.equal(queue.counts.unregistered, 0);
  const current = await f.open({ relay: {} });
  const answer = await current.run('create_incident_ticket', relayTitle);
  assert.equal(answer.status, 'OUTCOME_UNKNOWN'); assert.equal(answer.reason, 'STORAGE_RECOVERED');
  assert.equal(f.state().relays.has(f.operationId), false); assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
});

test('AT-059 committed-intent cell / AT-063 native: a committed finding keeps one intent and a later report dispatches once', async t => {
  const f = await relayStorageFixture(t, { label: 'ops-committed-intent' });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'ops-contract' });
  const gateway = await f.open({ relay: {} }); let reached = false;
  POST_APPEND.witness = ({ eventId }) => {
    const row = f.state().events.find(event => event.id === eventId);
    if (row?.type !== 'RELAY_INTENT_RECORDED') return;
    reached = true; delete POST_APPEND.witness;
    throw new IronTrellisError('WITNESS_SPLIT_VIEW', false, 'synthetic committed intent finding');
  };
  try {
    const first = await gateway.run('create_incident_ticket', relayTitle);
    assert.equal(reached, true); assert.equal(first.status, 'NOT_DISPATCHED'); assert.equal(first.reason, 'COMMITTED_WITH_FINDING');
    assert.equal(first.relayWrite.written, true); assert.equal(f.countCalls(), 0);
    const rows = () => f.state().events.filter(row => row.type === 'RELAY_INTENT_RECORDED' && row.data.intentId === f.operationId);
    assert.equal(rows().length, 1); assert.equal(first.relayWrite.eventId, rows()[0].id);
    f.persist();
    const again = await gateway.run('create_incident_ticket', relayTitle);
    assert.equal(again.dispatchPerformed, true, JSON.stringify(again)); assert.equal(f.countCalls(), 1); assert.equal(rows().length, 1);
  } finally { delete POST_APPEND.witness; await gateway.close(); }
});

test('AT-079 native: an operation never admitted has no chain and the operator gets the queue/run next step', async t => {
  const f = await fixture(t, 'never'), before = f.historyBytes(), result = runCli(f, args(f, 'cancel'), 2);
  assert.equal(result.reason, 'RELAY_UNKNOWN_INTENT'); assert.equal(result.written, false); explain(result);
  assert.match(result.nextStep, /queue/); assert.match(result.nextStep, /run/i); assert.deepEqual(f.historyBytes(), before);
});

test('AT-071 native embedded lease: spawned hold/release run beside a gateway and preserve its lease', async t => {
  const f = await fixture(t), lease = acquireHostLease(f.config.storage); let gateway;
  try {
    gateway = await f.open({ relay: {} });
    const file = join(f.config.storage, LOCK_FILE), before = readFileSync(file);
    assert.equal(runCli(f, args(f, 'hold')).status, 'RECORDED');
    assert.equal(gateway.status('contract_0').relay.held, true); assert.deepEqual(readFileSync(file), before); lease.assertOwned();
    assert.equal(runCli(f, args(f, 'release')).status, 'RECORDED');
    assert.equal(gateway.status('contract_0').relay.held, false); assert.deepEqual(readFileSync(file), before); lease.assertOwned();
    assert.equal(f.countCalls(), 0);
  } finally { await gateway?.close(); lease.release(); }
});

for (const state of STATES.slice(0, 6)) for (const command of ['cancel', 'reschedule', 'hold', 'release']) {
  test(`AT-076 native: ${state} ${command} matches the advertised remedy contract`, async t => {
    const f = await fixture(t, state), before = f.historyBytes(), row = queueCli(f).rows[0];
    const remedy = row.remedies.find(value => value.name === command);
    let argv = args(f, command);
    if (remedy !== undefined) {
      const values = { '<gateway.json>': f.configFile, '<new-id>': `listed:${++childNumber}`, '<identifier>': 'ops:contract',
        '<session>': f.operator.session, '<file>': f.operator.keyFile, '<time>': new Date(f.now() + 3_600_000).toISOString() };
      argv = remedy.command.split(' ').slice(1).map(value => values[value] ?? value);
      assert.ok(argv.every(value => !value.includes('<')), 'all advertised placeholders are filled');
    }
    let result;
    try { result = runCli(f, argv, remedy === undefined ? 2 : 0, state === 'attempt'); }
    catch (error) {
      if (state === 'overdue' && command === 'hold') t.diagnostic('AT076_GAP ' + JSON.stringify({ queue: row, child: f.lastChild }));
      throw error;
    }
    if (remedy !== undefined) { assert.equal(result.status, 'RECORDED'); assert.equal(result.written, true); }
    else { assert.equal(result.status, 'REFUSED'); assert.equal(result.written, false); assert.deepEqual(f.historyBytes(), before); }
    if (state === 'attempt') { assert.equal(result.reason, 'DISPATCH_STARTED'); assert.equal(f.lastSigns, 0); }
    assert.equal(f.countCalls(), 0);
  });
}

for (const variant of ['no-policy-operator', 'connector', 'unknown', 'wrong-key']) {
  test(`AT-077 native: signer refusal ${variant} is precise and writes nothing`, async t => {
    const f = await fixture(t);
    if (variant === 'no-policy-operator') {
      await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'none' });
      f.setNow(Math.max(Date.now(), f.state().head.canonicalTime));
    }
    const extra = variant === 'connector' ? { session: f.connectorSigner.session, key: f.config.connector.keyFile }
      : variant === 'unknown' ? { session: 'unknown' } : {};
    if (variant === 'wrong-key') {
      extra.key = join(f.directory, 'wrong.key'); writeFileSync(extra.key, generateKeyPair('ed25519', 'wrong').privateKey + '\n', { mode: 0o600 });
    }
    const before = f.historyBytes(), result = runCli(f, args(f, 'cancel', extra), 2, true);
    assert.equal(result.reason, { 'no-policy-operator': 'RELAY_OPERATOR_SIGNER_REQUIRED', connector: 'RELAY_SIGNER', unknown: 'RUNTIME_NOT_CURRENT', 'wrong-key': 'KEY_MISMATCH' }[variant]);
    assert.equal(result.written, false); explain(result); assert.deepEqual(f.historyBytes(), before); assert.equal(f.lastSigns, 0);
  });
}

for (const variant of ['future', 'overdue', 'now', 'too-far', 'not-time', 'anchored', 'unchanged']) {
  test(`AT-078 native: absolute reschedule ${variant}`, async t => {
    const f = variant === 'overdue' ? await realOverdue(t) : await fixture(t, variant === 'anchored' ? 'anchored' : 'pending');
    const deadline = variant === 'now' ? new Date(f.now()).toISOString() : variant === 'too-far' ? new Date(f.now() + 2_592_001_000).toISOString()
      : variant === 'not-time' ? '3600' : variant === 'unchanged' ? new Date(f.state().relays.get(f.id).expiresAt).toISOString()
      : new Date(f.now() + 3_600_000).toISOString();
    const before = f.historyBytes(), allowed = ['future', 'overdue', 'unchanged'].includes(variant);
    const result = runCli(f, args(f, 'reschedule', { deadline }), allowed ? 0 : 2, variant === 'unchanged');
    if (variant === 'unchanged') { assert.equal(result.status, 'UNCHANGED'); assert.equal(result.written, false); assert.equal(f.lastSigns, 0); }
    else if (allowed) { assert.equal(result.status, 'RECORDED'); assert.equal(f.state().relays.get(f.id).expiresAt, Date.parse(deadline)); }
    else { assert.equal(result.reason, variant === 'not-time' ? 'USAGE' : variant === 'anchored' ? 'RELAY_NOT_PENDING' : 'RELAY_DEADLINE_INVALID'); if (variant === 'not-time') assert.match(result.message, /--expires-at/); }
    if (!allowed || variant === 'unchanged') assert.deepEqual(f.historyBytes(), before);
    if (variant === 'overdue') {
      const waited = await f.gateway.run('create_incident_ticket', relayTitle);
      assert.equal(waited.reason, 'DELAYED', JSON.stringify(waited)); await f.gateway.close();
    }
    assert.equal(f.countCalls(), 0);
  });
}

for (const variant of ['truncated', 'signed-byte', 'missing-pin']) {
  test(`AT-074/091 native: ${variant} halts the queue without writing`, async t => {
    const f = await fixture(t); await f.owner.close();
    const original = f.historyBytes().toString();
    if (variant === 'truncated') writeFileSync(f.local.historyFile, original.slice(0, original.lastIndexOf('\n', original.length - 2) + 1));
    if (variant === 'signed-byte') {
      assert.ok(original.includes('ops-contract')); writeFileSync(f.local.historyFile, original.replace('ops-contract', 'ops-contraCt'));
    }
    if (variant === 'missing-pin') unlinkSync(f.local.historyFile + '.head');
    const before = f.historyBytes(), result = runCli(f, ['relay-queue', '--config', f.configFile], 2);
    assert.equal(result.health, 'HALTED'); assert.equal(result.halt.code, variant === 'signed-byte' ? 'INVALID_HISTORY' : 'ROLLBACK_DETECTED');
    explain(result.halt); assert.deepEqual(result.rows, []); assert.deepEqual(f.historyBytes(), before);
    await assert.rejects(f.open({ relay: {} }), error => error.code === result.halt.code);
    assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
  });
}

for (const suffix of ['relay-journal.jsonl', 'relay-expected.json']) {
  test(`AT-058 native: unreadable legacy ${suffix} is recognized by name and untouched`, { skip: WIN_SKIP_MODES }, async t => {
    const f = await fixture(t), name = `${'a'.repeat(64)}.${suffix}`, file = join(f.config.storage, name);
    // F has already initialized its base anchoring binding before a legacy
    // test file is planted. That base anchor-instance file is not a relay file.
    const initial = await f.open({ relay: {} }); await initial.close();
    const before = readdirSync(f.config.storage).sort(); writeFileSync(file, '', { mode: 0o600 }); chmodSync(file, 0);
    const originalOpen = fs.openSync; let opens = 0;
    const stub = mock.method(fs, 'openSync', function (path, ...rest) { if (path === file) { opens++; throw new Error('the legacy file must not be opened'); } return originalOpen.call(this, path, ...rest); });
    syncBuiltinESMExports();
    try {
      await assert.rejects(f.open({ relay: {} }), error => { assert.equal(error.code, 'RELAY_LEGACY_RECORDS'); assert.ok(error.detail.includes(name)); return true; });
      const without = await f.open({ relay: undefined }); await without.close();
      assert.equal(opens, 0); assert.equal(statSync(file).mode & 0o777, 0); assert.equal(statSync(file).size, 0);
      assert.deepEqual(readdirSync(f.config.storage).sort(), [...before, name].sort(), 'no other file created or removed');
    } finally {
      stub.mock.restore(); syncBuiltinESMExports();
      // AT-058 owns the planted-file exception. Assert its state above, then
      // remove only this test input before the shared fixture's ordinary N0 check.
      unlinkSync(file);
    }
  });
}

test('AT-081 native component: all code messages have next steps and exclude internal terms', () => {
  const forbidden = /\b(?:V1|V2|CAS|tenure|seq|glue|journal|edition|Fable|H2|hook|facts|replay)\b/i;
  for (const [use, table] of Object.entries(RELAY_CODES)) for (const [code, value] of Object.entries(table)) {
    assert.equal(typeof value.message, 'string', `${use}/${code}`); assert.ok(value.message);
    assert.equal(typeof value.nextStep, 'string', `${use}/${code}`); assert.ok(value.nextStep);
    assert.doesNotMatch(value.message + ' ' + value.nextStep, forbidden, `${use}/${code}`);
  }
});
test('AT-080/087 native display component: reason changes emit once, values truncate, and the map evicts at 4096', () => {
  let now = 100; const writes = [];
  const stub = mock.method(process.stderr, 'write', function (value) { writes.push(String(value)); return true; });
  try {
    const live = relayLiveReasons(() => now);
    live.remember('display', 'FIRST'); live.remember('display', 'FIRST');
    assert.deepEqual(live.read('display'), { liveReason: 'FIRST', liveReasonAt: 100 });
    now++; live.remember('display', 'SECOND'); assert.equal(writes.length, 2);
    assert.equal(live.read('display').liveReasonAt, 101); live.forget('display');
    assert.deepEqual(live.read('display'), { liveReason: null, liveReasonAt: null });
    live.remember('long', 'x'.repeat(201)); assert.equal(live.read('long').liveReason.length, 200); live.forget('long');
    for (let i = 0; i < 5000; i++) live.remember(`display:${i}`, 'WAIT');
    assert.equal(Array.from({ length: 5000 }, (_, i) => live.read(`display:${i}`).liveReason).filter(value => value !== null).length, 4096);
    assert.equal(live.read('display:903').liveReason, null); assert.equal(live.read('display:904').liveReason, 'WAIT');
    for (let i = 0; i < 5000; i++) live.forget(`display:${i}`);
    for (let i = 0; i < 5000; i++) assert.equal(live.read(`display:${i}`).liveReason, null);
  } finally { stub.mock.restore(); }
});
test('AT-082 native: help advertises the five commands and required safe-repeat operands', () => {
  const child = spawnSync(process.execPath, [OPS, '--help'], { encoding: 'utf8', timeout: 10_000 });
  assert.equal(child.status, 0); assert.equal(child.stderr, '');
  for (const command of ['queue', 'cancel', 'reschedule', 'hold', 'release']) assert.match(child.stdout, new RegExp(`relay-${command}`));
  for (const flag of ['--after <cursor>', '--recovered', '--expires-at <time>', '--command-id <id>']) assert.ok(child.stdout.includes(flag));
  assert.doesNotMatch(child.stdout, /reroute|relay-resolve|\bpause\b|--token|--expires-in/);
  assert.match(child.stdout, /same --command-id.*repeat.*new id.*new decision/);
});
test('AT-084/086 native: gateway exposes a queue only, rejects an operator option, and refuses queue/run after close', async t => {
  const f = await fixture(t), gateway = await f.open({ relay: {} });
  assert.ok(Object.keys(gateway).includes('relayQueue'));
  for (const name of ['relayResolve', 'relayCancel', 'relayHold', 'relayRelease', 'relayReschedule', 'relayPause']) assert.equal(Object.hasOwn(gateway, name), false);
  await assert.rejects(f.open({ relay: { operatorSigner: {} } }), error => error.code === 'INVALID_INPUT');
  const before = f.historyBytes(); await gateway.close();
  assert.equal(gateway.relayQueue().reason, 'GATEWAY_UNAVAILABLE');
  assert.equal((await gateway.run('contract_0', { title: 'Synthetic' })).reason, 'GATEWAY_UNAVAILABLE');
  assert.deepEqual(f.historyBytes(), before); assert.equal(f.countCalls(), 0);
});
test('AT-084 native: while close drains a parked relay SIGN, new run and queue refuse without another await mark', async t => {
  const f = await relayStorageFixture(t, { label: 'ops-close-in-flight' });
  await f.owner.setRelayPolicy({ connectorSession: f.connectorSigner.session, operatorSession: null, reason: 'ops-contract' });
  const entered = deferred(), release = deferred(); let once = false;
  const gateway = await f.open({ relay: {}, connectorSigner: { session: f.connectorSigner.session,
    async signHash(hash) { if (!once) { once = true; entered.resolve(); await release.promise; } return f.connectorSigner.signHash(hash); } } });
  const running = gateway.run('create_incident_ticket', relayTitle); let closed = false, closing;
  try {
    await Promise.race([entered.promise, running.then(value => assert.fail(`run ended before SIGN: ${JSON.stringify(value)}`))]);
    closing = gateway.close().then(() => { closed = true; }); const before = h2Trace.length;
    assert.equal(gateway.relayQueue().reason, 'GATEWAY_UNAVAILABLE');
    assert.equal((await gateway.run('create_incident_ticket', relayTitle)).reason, 'GATEWAY_UNAVAILABLE');
    assert.equal(h2Trace.length, before); assert.equal(closed, false);
  } finally { release.resolve(); }
  await running; await closing; assert.equal(closed, true); assert.equal(f.countCalls(), 0);
});
